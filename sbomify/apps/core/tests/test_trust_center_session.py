"""Signing a reader in on a Trust Center served from its own host.

A Trust Center lives on a custom domain or a Trust Center subdomain, where the
app domain's session cookie is never sent. An approved reader was therefore
anonymous on every page that offered them their gated artifacts, and could not
download any of them. These tests walk the handoff that signs them in there,
and pin down how little the session it creates is allowed to do.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
from asgiref.sync import async_to_sync, sync_to_async
from asgiref.testing import ApplicationCommunicator
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.consumers import WS_CLOSE_POLICY_VIOLATION
from sbomify.apps.core.models import Product
from sbomify.apps.core.utils import broadcast_to_user
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM, Component
from sbomify.apps.teams.models import Member, Workspace
from sbomify.asgi import application

TRUST_HOST = "trust.example.com"
APP_HOST = "localhost"


@pytest.fixture(autouse=True)
def _clear_cache():
    cache.clear()
    yield
    cache.clear()


def _workspace(name: str, domain: str | None) -> Workspace:
    workspace = Workspace.objects.create(
        name=name, billing_plan="business", custom_domain=domain, custom_domain_validated=bool(domain)
    )
    workspace.is_public = True
    workspace.save(update_fields=["is_public"])
    return workspace


def _gated_document(team: Workspace, name: str = "Gated") -> Document:
    component = Component.objects.create(
        name=name,
        team=team,
        component_type=Component.ComponentType.DOCUMENT,
        visibility=Component.Visibility.GATED,
    )
    return Document.objects.create(
        name=f"{name} report",
        component=component,
        document_type=Document.DocumentType.SPECIFICATION,
        document_filename=f"{name}.pdf",
        content_type="application/pdf",
        source="manual_upload",
    )


def _approve(team: Workspace, user) -> None:
    AccessRequest.objects.create(team=team, user=user, status=AccessRequest.Status.APPROVED)
    Member.objects.create(team=team, user=user, role="guest")


@pytest.fixture
def team():
    return _workspace("Gating Co", TRUST_HOST)


@pytest.fixture
def reader():
    return get_user_model().objects.create_user(username="reader", email="reader@example.com", password="x")


@pytest.fixture
def product_sbom(tmp_path):
    """Stand in for the aggregate builder, which reads artifacts from object storage."""
    package = tmp_path / "product.cdx.json"
    package.write_text("{}")
    with patch("sbomify.apps.core.views.get_product_sbom_package", return_value=package):
        yield


def _download(client: Client, document: Document):
    with patch("sbomify.apps.documents.views.document_download.StorageClient") as storage:
        storage.return_value = MagicMock(get_document_data=MagicMock(return_value=b"gated bytes"))
        return client.get(reverse("documents:document_download", kwargs={"document_id": document.id}))


def _handoff_url(team: Workspace, reader, next_path: str = "/") -> str:
    """Sign in on the app domain and confirm; return where it sends the reader."""
    app = Client(HTTP_HOST=APP_HOST)
    app.force_login(reader)
    response = app.post(
        reverse("core:trust_center_sign_in", kwargs={"workspace_key": team.key}),
        {"next": next_path},
    )
    assert response.status_code == 302
    return response["Location"]


def _signed_in_trust_center(team: Workspace, reader, host: str = TRUST_HOST) -> Client:
    location = urlsplit(_handoff_url(team, reader))
    client = Client(HTTP_HOST=host)
    response = client.get(f"{location.path}?{location.query}")
    assert response.status_code == 302
    return client


@pytest.mark.django_db
class TestApprovedReaderOnTheTrustCenterHost:
    def test_an_approved_reader_is_anonymous_there_without_the_handoff(self, team, reader):
        document = _gated_document(team)
        _approve(team, reader)

        assert _download(Client(HTTP_HOST=TRUST_HOST), document).status_code == 403

    def test_signing_in_from_the_trust_center_goes_through_the_app_domain(self, team):
        response = Client(HTTP_HOST=TRUST_HOST).get("/login/", {"next": "/component/x/"})

        assert response.status_code == 302
        location = urlsplit(response["Location"])
        assert location.netloc == "localhost:8001"
        assert location.path == reverse("core:trust_center_sign_in", kwargs={"workspace_key": team.key})
        assert parse_qs(location.query)["next"] == ["/component/x/"]

    def test_the_app_domain_asks_before_handing_over(self, team, reader):
        app = Client(HTTP_HOST=APP_HOST)
        app.force_login(reader)

        response = app.get(reverse("core:trust_center_sign_in", kwargs={"workspace_key": team.key}), {"next": "/x/"})

        assert response.status_code == 200
        content = response.content.decode()
        assert TRUST_HOST in content
        assert reader.email in content

    def test_the_handoff_points_at_the_workspace_own_host(self, team, reader):
        location = urlsplit(_handoff_url(team, reader, "/component/x/"))

        assert location.netloc == TRUST_HOST
        assert location.path == reverse("core:trust_center_session")
        assert parse_qs(location.query)["next"] == ["/component/x/"]

    def test_an_approved_reader_downloads_after_the_handoff(self, team, reader):
        document = _gated_document(team)
        _approve(team, reader)

        client = _signed_in_trust_center(team, reader)

        response = _download(client, document)
        assert response.status_code == 200
        assert response.content == b"gated bytes"

    def test_the_handoff_lands_on_the_page_the_reader_came_from(self, team, reader):
        location = urlsplit(_handoff_url(team, reader, "/component/x/"))

        response = Client(HTTP_HOST=TRUST_HOST).get(f"{location.path}?{location.query}")

        assert response["Location"] == "/component/x/"

    def test_an_absolute_next_is_not_followed(self, team, reader):
        location = urlsplit(_handoff_url(team, reader, "//evil.example.net/"))

        response = Client(HTTP_HOST=TRUST_HOST).get(f"{location.path}?{location.query}")

        assert response["Location"] == "/"

    def test_a_reader_still_waiting_is_still_refused(self, team, reader):
        document = _gated_document(team)
        AccessRequest.objects.create(team=team, user=reader, status=AccessRequest.Status.PENDING)

        client = _signed_in_trust_center(team, reader)

        assert _download(client, document).status_code == 403


@pytest.mark.django_db
class TestHandoffToken:
    def test_a_token_works_once(self, team, reader):
        location = urlsplit(_handoff_url(team, reader))
        url = f"{location.path}?{location.query}"

        assert Client(HTTP_HOST=TRUST_HOST).get(url).status_code == 302
        assert Client(HTTP_HOST=TRUST_HOST).get(url).status_code == 400

    def test_a_token_is_refused_on_another_host(self, team, reader):
        _workspace("Other Co", "trust.other.example.com")
        location = urlsplit(_handoff_url(team, reader))

        response = Client(HTTP_HOST="trust.other.example.com").get(f"{location.path}?{location.query}")

        assert response.status_code == 400

    def test_a_tampered_token_is_refused(self, team, reader):
        location = urlsplit(_handoff_url(team, reader))
        token = parse_qs(location.query)["token"][0]

        response = Client(HTTP_HOST=TRUST_HOST).get(reverse("core:trust_center_session"), {"token": token + "x"})

        assert response.status_code == 400

    def test_the_session_endpoint_does_nothing_on_the_app_domain(self, team, reader):
        location = urlsplit(_handoff_url(team, reader))

        response = Client(HTTP_HOST=APP_HOST).get(f"{location.path}?{location.query}")

        assert response.status_code == 404

    def test_the_handoff_is_not_offered_from_a_trust_center_host(self, team, reader):
        client = Client(HTTP_HOST=TRUST_HOST)
        client.force_login(reader)

        response = client.post(reverse("core:trust_center_sign_in", kwargs={"workspace_key": team.key}))

        assert response.status_code == 404

    def test_a_workspace_without_its_own_host_has_nothing_to_hand_over_to(self, reader):
        plain = _workspace("Plain Co", None)
        app = Client(HTTP_HOST=APP_HOST)
        app.force_login(reader)

        response = app.post(reverse("core:trust_center_sign_in", kwargs={"workspace_key": plain.key}))

        assert response.status_code == 404


@pytest.mark.django_db
class TestScopedSession:
    def test_the_session_is_anonymous_on_the_app_domain(self, team, reader):
        client = _signed_in_trust_center(team, reader)
        cookie = client.cookies["sessionid"].value

        app = Client(HTTP_HOST=APP_HOST)
        app.cookies["sessionid"] = cookie
        response = app.get(reverse("core:trust_center_access"))

        assert response.status_code == 302
        assert "/login/" in response["Location"]

    def test_the_session_does_not_reach_the_app_on_the_trust_center_host(self, team, reader):
        client = _signed_in_trust_center(team, reader)

        response = client.get(reverse("core:trust_center_access"))

        assert response.status_code == 302

    @pytest.mark.parametrize("page", ["dashboard", "dashboard_trends", "repository_setup"])
    def test_a_member_is_asked_to_sign_in_on_a_page_of_the_app(self, team, reader, page):
        Member.objects.create(team=team, user=reader, role="member")
        client = _signed_in_trust_center(team, reader)
        assert client.session["current_workspace"]["key"] == team.key

        response = client.get(reverse(f"core:{page}"))

        assert response.status_code == 302
        assert "/login/" in response["Location"]

    def test_the_session_does_not_reach_another_workspace(self, team, reader):
        other = _workspace("Other Co", "trust.other.example.com")
        elsewhere = _gated_document(other, "Elsewhere")
        _approve(other, reader)
        _approve(team, reader)

        client = _signed_in_trust_center(team, reader)

        assert _download(client, elsewhere).status_code == 403

    def test_the_session_does_not_ask_another_workspace_for_access(self, team, reader):
        other = _workspace("Other Co", "trust.other.example.com")
        client = _signed_in_trust_center(team, reader)

        client.post(reverse("documents:request_access", kwargs={"workspace_key": other.key}))

        assert not AccessRequest.objects.filter(team=other, user=reader).exists()

    def test_the_session_asks_its_own_workspace_for_access(self, team, reader):
        client = _signed_in_trust_center(team, reader)

        client.post(reverse("documents:request_access", kwargs={"workspace_key": team.key}))

        assert AccessRequest.objects.filter(team=team, user=reader, status=AccessRequest.Status.PENDING).exists()

    def test_the_session_does_not_download_a_private_product_of_another_workspace(self, team, reader, product_sbom):
        other = _workspace("Other Co", "trust.other.example.com")
        Member.objects.create(team=other, user=reader, role="owner")
        product = Product.objects.create(name="Secret", team=other, is_public=False)

        client = _signed_in_trust_center(team, reader)

        url = reverse("core:sbom_download_product", kwargs={"product_id": product.id})
        assert client.get(url).status_code == 403

    def test_a_member_downloads_a_private_product_of_the_workspace_they_signed_in_to(self, team, reader, product_sbom):
        Member.objects.create(team=team, user=reader, role="operator")
        product = Product.objects.create(name="Secret", team=team, is_public=False)

        client = _signed_in_trust_center(team, reader)

        url = reverse("core:sbom_download_product", kwargs={"product_id": product.id})
        assert client.get(url).status_code == 200

    @pytest.mark.parametrize("own", [True, False])
    def test_the_session_changes_no_artifact(self, team, reader, own):
        """Neither in another workspace nor in its own: an owner manages it from the app."""
        workspace = team if own else _workspace("Other Co", "trust.other.example.com")
        Member.objects.create(team=workspace, user=reader, role="owner")
        document = _gated_document(workspace)
        component = Component.objects.create(name="App", team=workspace, visibility=Component.Visibility.PUBLIC)
        sbom = SBOM.objects.create(name="app", component=component, format="cyclonedx", format_version="1.6")

        client = _signed_in_trust_center(team, reader)
        sboms = reverse("sboms:sboms_table_public", kwargs={"component_id": component.id})
        documents = reverse("documents:documents_table_public", kwargs={"component_id": document.component_id})
        edit = {"document_id": document.id, "name": "Renamed", "version": "2", "document_type": "specification"}
        client.post(sboms, {"_method": "DELETE", "sbom_id": sbom.id}, HTTP_HX_REQUEST="true")
        client.post(documents, {"_method": "PATCH", **edit}, HTTP_HX_REQUEST="true")
        assert Document.objects.get(pk=document.pk).name == document.name
        client.post(documents, {"_method": "DELETE", "document_id": document.id}, HTTP_HX_REQUEST="true")

        assert SBOM.objects.filter(pk=sbom.pk).exists()
        assert Document.objects.filter(pk=document.pk).exists()

    def test_signing_out_of_the_trust_center_stays_on_it(self, team, reader):
        client = _signed_in_trust_center(team, reader)

        response = client.get(reverse("core:logout"))

        assert response["Location"] == "/"
        document = _gated_document(team)
        _approve(team, reader)
        assert _download(client, document).status_code == 403


async def _open_socket(client: Client, path: str, host: str) -> ApplicationCommunicator:
    """A WebSocket to the real application, with the client's session cookie."""
    cookie = f"{settings.SESSION_COOKIE_NAME}={client.cookies[settings.SESSION_COOKIE_NAME].value}"
    headers = [(b"host", host.encode()), (b"cookie", cookie.encode()), (b"origin", f"https://{host}".encode())]
    scope = {"type": "websocket", "path": path, "headers": headers, "query_string": b"", "subprotocols": []}
    socket = ApplicationCommunicator(application, scope)
    await socket.send_input({"type": "websocket.connect"})
    assert (await socket.receive_output())["type"] == "websocket.accept"
    return socket


def _refused(client: Client, path: str, host: str) -> bool:
    """Whether the server closes the socket with its verdict instead of keeping it open."""

    async def drive() -> bool:
        socket = await _open_socket(client, path, host)
        if await socket.receive_nothing():
            await socket.send_input({"type": "websocket.disconnect", "code": 1000})
            return False
        closed = await socket.receive_output()
        assert (closed["type"], closed["code"]) == ("websocket.close", WS_CLOSE_POLICY_VIOLATION)
        return True

    return async_to_sync(drive)()


def _heard(client: Client, host: str, user, *workspaces: Workspace) -> list[str]:
    """What the user's own channel delivers of one message about each workspace."""

    async def drive() -> list[str]:
        socket = await _open_socket(client, "/ws/user/", host)
        assert await socket.receive_nothing()
        for workspace in workspaces:
            await sync_to_async(broadcast_to_user)(
                user.id, "access_request_updated", {"about": workspace.name}, workspace_key=workspace.key
            )
        heard = []
        while not await socket.receive_nothing():
            heard.append(json.loads((await socket.receive_output())["text"])["about"])
        await socket.send_input({"type": "websocket.disconnect", "code": 1000})
        return heard

    return async_to_sync(drive)()


@pytest.mark.django_db
class TestScopedSessionOnWebSockets:
    """A handshake skips the HTTP middleware, so these drive the real ASGI application."""

    @pytest.fixture(autouse=True)
    def _in_process(self, settings):
        """No broker, and the test's own transaction left open: Channels drops stale connections around each query."""
        settings.CHANNEL_LAYERS = {"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}}
        with patch("channels.db.close_old_connections"):
            yield

    def test_the_session_opens_no_workspace_feed(self, team, reader):
        other = _workspace("Other Co", "trust.other.example.com")
        for workspace in (team, other):
            Member.objects.create(team=workspace, user=reader, role="owner")
        client = _signed_in_trust_center(team, reader)

        for workspace in (team, other):
            for host in (TRUST_HOST, APP_HOST):
                assert _refused(client, f"/ws/workspace/{workspace.key}/", host), (workspace.name, host)

    def test_the_session_reads_its_user_channel_on_its_own_host_only(self, team, reader):
        _workspace("Other Co", "trust.other.example.com")
        client = _signed_in_trust_center(team, reader)

        assert not _refused(client, "/ws/user/", TRUST_HOST)
        for host in (APP_HOST, "trust.other.example.com", "unknown.example.com"):
            assert _refused(client, "/ws/user/", host), host

    def test_the_session_hears_about_its_own_workspace_only(self, team, reader):
        other = _workspace("Other Co", "trust.other.example.com")
        client = _signed_in_trust_center(team, reader)

        assert _heard(client, TRUST_HOST, reader, other, team) == ["Gating Co"]

    def test_the_session_ends_with_the_workspace_claim_to_the_host(self, team, reader):
        client = _signed_in_trust_center(team, reader)
        Workspace.objects.filter(pk=team.pk).update(custom_domain=None)
        cache.clear()

        assert _refused(client, "/ws/user/", TRUST_HOST)

    def test_an_app_session_keeps_every_socket(self, team, reader):
        other = _workspace("Other Co", "trust.other.example.com")
        Member.objects.create(team=team, user=reader, role="operator")
        client = Client(HTTP_HOST=APP_HOST)
        client.force_login(reader)

        assert not _refused(client, f"/ws/workspace/{team.key}/", APP_HOST)
        assert _heard(client, APP_HOST, reader, other, team) == ["Other Co", "Gating Co"]


@pytest.mark.django_db
class TestTrustCenterAccessPage:
    def test_lists_every_request_with_its_status(self, team, reader):
        plain = _workspace("Plain Co", None)
        AccessRequest.objects.create(team=team, user=reader, status=AccessRequest.Status.APPROVED)
        AccessRequest.objects.create(team=plain, user=reader, status=AccessRequest.Status.PENDING)
        app = Client(HTTP_HOST=APP_HOST)
        app.force_login(reader)

        response = app.get(reverse("core:trust_center_access"))

        assert response.status_code == 200
        content = response.content.decode()
        assert "Gating Co" in content
        assert "Plain Co" in content
        assert "Access granted" in content
        assert "Waiting for review" in content
        # A Trust Center on its own host is linked through the handoff, so the
        # reader arrives signed in; one on the app domain is linked directly.
        assert reverse("core:trust_center_sign_in", kwargs={"workspace_key": team.key}) in content
        assert reverse("core:workspace_public", kwargs={"workspace_key": plain.key}) in content

    def test_shows_only_the_signed_in_reader_requests(self, team, reader):
        someone = get_user_model().objects.create_user(username="someone", email="someone@example.com")
        AccessRequest.objects.create(team=team, user=someone, status=AccessRequest.Status.APPROVED)
        app = Client(HTTP_HOST=APP_HOST)
        app.force_login(reader)

        response = app.get(reverse("core:trust_center_access"))

        assert "Gating Co" not in response.content.decode()
        assert "No access requests" in response.content.decode()

    def test_a_guest_reaches_it_from_the_workspace_they_asked(self, team, reader):
        _approve(team, reader)
        app = Client(HTTP_HOST=APP_HOST)
        app.force_login(reader)
        session = app.session
        session["current_workspace"] = {"key": team.key, "role": "guest", "name": team.name}
        session.save()

        response = app.get(reverse("core:trust_center_access"))

        assert response.status_code == 200
