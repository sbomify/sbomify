"""Reading a TEA server connects only to an address that was checked, over real sockets.

Loopback addresses stand in for the internet here: 127.0.0.2 and ::1 count as
public, 127.0.0.1 does not.
"""

from __future__ import annotations

import codecs
import ipaddress
import json
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.test import override_settings
from libtea.exceptions import TeaDiscoveryError

from sbomify.apps.core.domain.exceptions import ExternalServiceError
from sbomify.apps.tea.services import remote

NAME = "tea.example.com"
PUBLIC, PUBLIC_V6, PRIVATE = "127.0.0.2", "::1", "127.0.0.1"
COMPONENT = "8ab3c557-7f36-4e6e-9e1a-6c1d5f0a2b11"
RELEASES = f"/tea/v1.0.0/component/{COMPONENT}/releases"
NO_RELEASES = b'{"hasNext": false, "results": []}'


@pytest.fixture(autouse=True)
def public_addresses(mocker):
    public = {ipaddress.ip_address(address) for address in (PUBLIC, PUBLIC_V6)}
    mocker.patch.object(remote, "is_public_address", lambda address: address in public)


@pytest.fixture(autouse=True)
def dns(mocker) -> dict[str, list[list[str]]]:
    """Each name's answers, one per lookup. An empty one is a lookup that fails. The last one repeats."""
    answers: dict[str, list[list[str]]] = {}
    resolve = socket.getaddrinfo

    def getaddrinfo(host, port, *args, **kwargs):
        if host not in answers:
            return resolve(host, port, *args, **kwargs)
        left = answers[host]
        addresses = left.pop(0) if len(left) > 1 else left[0]
        if not addresses:
            raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
        return [info for address in addresses for info in resolve(address, port, type=socket.SOCK_STREAM)]

    mocker.patch("socket.getaddrinfo", side_effect=getaddrinfo)
    return answers


@pytest.fixture
def certificate(tmp_path, monkeypatch) -> ssl.SSLContext:
    """A certificate for NAME, www.NAME and ::1, trusted for the test."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, NAME)])
    names = [x509.DNSName(NAME), x509.DNSName(f"www.{NAME}"), x509.IPAddress(ipaddress.ip_address(PUBLIC_V6))]
    now = datetime.now(UTC)
    signed = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "server.pem"
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        + signed.public_bytes(serialization.Encoding.PEM)
    )
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(path))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    return context


class Server(ThreadingHTTPServer):
    """Answers every path in ``answers`` and remembers who connected, what was asked and what was read in full."""

    daemon_threads = True

    def __init__(self, address: str, port: int, tls: ssl.SSLContext | None) -> None:
        self.address_family = socket.AF_INET6 if ":" in address else socket.AF_INET
        self.tls = tls
        self.connections = 0
        self.asked: list[tuple[str, str]] = []
        self.sent: list[str] = []
        self.answers: dict[str, tuple[int, dict[str, str], bytes]] = {RELEASES: (200, {}, NO_RELEASES)}
        super().__init__((address, port), Handler)

    @property
    def port(self) -> int:
        return self.server_address[1]

    def get_request(self):
        connection, client = super().get_request()
        self.connections += 1
        if self.tls is not None:
            connection = self.tls.wrap_socket(connection, server_side=True)
        return connection, client


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        url = self.path.partition("?")[0]
        self.server.asked.append((self.headers["Host"], url))
        status, headers, body = self.server.answers.get(url.removeprefix(f"http://{NAME}"), (404, {}, b"{}"))
        self.send_response(status)
        for name, value in {"Content-Length": str(len(body)), **headers}.items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            return  # the client closed the connection before it read everything
        self.server.sent.append(url)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def serve():
    started: list[Server] = []

    def start(address: str, *, port: int = 0, tls: ssl.SSLContext | None = None) -> Server:
        server = Server(address, port, tls)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        started.append(server)
        return server

    yield start
    for server in started:
        server.shutdown()
        server.server_close()


def _releases(base: str) -> list[dict]:
    return remote.component_releases(remote.RemoteServer(f"{base}/tea/v1.0.0", "1.0.0"), COMPONENT)


@pytest.mark.parametrize("checks_passed", [1, 2])
def test_a_request_never_reaches_an_address_that_was_not_checked(dns, serve, certificate, checks_passed):
    public = serve(PUBLIC, tls=certificate)
    private = serve(PRIVATE, port=public.port, tls=certificate)
    dns[NAME] = [[PUBLIC]] * checks_passed + [[PRIVATE]]

    try:
        _releases(f"https://{NAME}:{public.port}")
    except ExternalServiceError:
        pass

    assert private.connections == 0


def test_the_request_and_the_certificate_keep_the_name(dns, serve, certificate):
    public = serve(PUBLIC, tls=certificate)
    dns[NAME] = [[PUBLIC]]

    assert _releases(f"https://{NAME}:{public.port}") == []

    assert public.asked == [(f"{NAME}:{public.port}", RELEASES)]


def test_a_certificate_for_another_name_is_refused(dns, serve, certificate):
    public = serve(PUBLIC, tls=certificate)
    dns["other.example.com"] = [[PUBLIC]]

    with pytest.raises(ExternalServiceError):
        _releases(f"https://other.example.com:{public.port}")

    assert public.connections
    assert public.asked == []


@pytest.mark.parametrize("host", [NAME, f"[{PUBLIC_V6}]"])
def test_an_ipv6_server_is_read(dns, serve, certificate, host):
    public = serve(PUBLIC_V6, tls=certificate)
    dns[NAME] = [[PUBLIC_V6]]

    assert _releases(f"https://{host}:{public.port}") == []

    assert public.asked == [(f"{host}:{public.port}", RELEASES)]


def test_the_next_checked_address_is_tried_when_one_does_not_answer(dns, serve, certificate):
    public = serve(PUBLIC, tls=certificate)
    dns[NAME] = [[PUBLIC_V6, PUBLIC]]

    assert _releases(f"https://{NAME}:{public.port}") == []


def test_a_lookup_that_fails_once_is_tried_again(dns, serve, certificate):
    public = serve(PUBLIC, tls=certificate)
    dns[NAME] = [[PUBLIC], [], [PUBLIC]]

    assert _releases(f"https://{NAME}:{public.port}") == []


def test_reads_over_an_open_connection_need_no_new_lookup(dns, serve, certificate):
    public = serve(PUBLIC, tls=certificate)
    dns[NAME] = [[PUBLIC], [PUBLIC], []]

    with remote.RemoteServer(f"https://{NAME}:{public.port}/tea/v1.0.0", "1.0.0").client() as client:
        for _ in range(3):
            client.get_component_releases(COMPONENT)

    assert (public.connections, len(public.asked)) == (1, 3)


def _discovery(url: str) -> tuple[int, dict[str, str], bytes]:
    document = {"schemaVersion": 1, "endpoints": [{"url": url, "versions": ["1.0.0"]}]}
    return 200, {}, json.dumps(document).encode()


def test_discovery_follows_a_redirect_to_another_checked_server(dns, serve, certificate):
    public = serve(PUBLIC, tls=certificate)
    dns[NAME] = dns[f"www.{NAME}"] = [[PUBLIC]]
    public.answers["/.well-known/tea"] = (302, {"Location": f"https://www.{NAME}:{public.port}/tea.json"}, b"")
    public.answers["/tea.json"] = _discovery(f"https://{NAME}:{public.port}/tea")

    server = remote.connect(f"{NAME}:{public.port}")

    assert server == remote.RemoteServer(f"https://{NAME}:{public.port}/tea/v1.0.0", "1.0.0")
    assert public.asked == [
        (f"{NAME}:{public.port}", "/.well-known/tea"),
        (f"www.{NAME}:{public.port}", "/tea.json"),
    ]


@pytest.mark.parametrize("target", ["https://internal.example.com:{port}/", "https://127.0.0.1:{port}/"])
def test_discovery_does_not_follow_a_redirect_to_a_refused_address(dns, serve, certificate, target):
    public = serve(PUBLIC, tls=certificate)
    private = serve(PRIVATE, port=public.port, tls=certificate)
    dns[NAME] = [[PUBLIC]]
    dns["internal.example.com"] = [[PRIVATE]]
    public.answers["/.well-known/tea"] = (302, {"Location": target.format(port=public.port)}, b"")

    with pytest.raises(ExternalServiceError, match="no TEA discovery document"):
        remote.connect(f"{NAME}:{public.port}")

    assert private.connections == 0


@pytest.mark.parametrize("checks_passed", [1, 2])
def test_discovery_never_reaches_an_address_that_was_not_checked(dns, serve, certificate, checks_passed):
    public = serve(PUBLIC, tls=certificate)
    private = serve(PRIVATE, port=public.port, tls=certificate)
    dns[NAME] = [[PUBLIC]] * checks_passed + [[PRIVATE]]

    with pytest.raises(ExternalServiceError):
        remote.connect(f"{NAME}:{public.port}")

    assert private.connections == 0


@pytest.mark.parametrize(
    "answer,requests",
    [
        ((302, {"Location": "/.well-known/tea"}, b""), remote.MAX_DISCOVERY_REDIRECTS + 1),
        ((200, {}, b"not json"), 1),
        ((500, {}, b""), 1),
    ],
    ids=["endless redirects", "not json", "server error"],
)
def test_discovery_gives_up_on_a_bad_answer(dns, serve, certificate, answer, requests):
    public = serve(PUBLIC, tls=certificate)
    dns[NAME] = [[PUBLIC]]
    public.answers["/.well-known/tea"] = answer

    with pytest.raises(ExternalServiceError, match="no TEA discovery document"):
        remote.connect(f"{NAME}:{public.port}")

    assert len(public.asked) == requests


def test_discovery_does_not_follow_a_redirect_to_plain_http(dns, serve, certificate):
    public, plain = serve(PUBLIC, tls=certificate), serve(PUBLIC)
    dns[NAME] = [[PUBLIC]]
    public.answers["/.well-known/tea"] = (302, {"Location": f"http://{NAME}:{plain.port}/tea.json"}, b"")
    plain.answers["/tea.json"] = _discovery(f"https://{NAME}:{public.port}/tea")

    with pytest.raises(ExternalServiceError, match="no TEA discovery document"):
        remote.connect(f"{NAME}:{public.port}")

    assert plain.connections == 0


def test_discovery_stops_reading_a_document_at_the_limit(dns, serve, certificate):
    public = serve(PUBLIC, tls=certificate)
    dns[NAME] = [[PUBLIC]]
    status, _headers, document = _discovery(f"https://{NAME}:{public.port}/tea")
    sent = document.ljust(remote.MAX_DISCOVERY_BYTES + 1)
    # More is announced than comes, so a read past the limit ends in another error.
    public.answers["/.well-known/tea"] = (status, {"Content-Length": str(len(sent) + 1), "Connection": "close"}, sent)

    with pytest.raises(TeaDiscoveryError, match="is over"):
        remote.fetch_well_known(f"{NAME}:{public.port}")


# More than the sockets in between hold, so the server can only send it all to a client that reads it.
LONG_BODY = bytes(32 * 1024 * 1024)


def test_discovery_does_not_read_the_body_of_a_redirect(dns, serve, certificate):
    public = serve(PUBLIC, tls=certificate)
    dns[NAME] = [[PUBLIC]]
    public.answers["/.well-known/tea"] = (302, {"Location": "/tea.json"}, LONG_BODY)
    public.answers["/tea.json"] = _discovery(f"https://{NAME}:{public.port}/tea")

    assert remote.connect(f"{NAME}:{public.port}").spec_version == "1.0.0"
    assert public.sent == ["/tea.json"]


def test_an_api_read_does_not_read_the_body_of_a_redirect(dns, serve, certificate):
    public = serve(PUBLIC, tls=certificate)
    dns[NAME] = [[PUBLIC]]
    public.answers[RELEASES] = (302, {"Location": "/other"}, LONG_BODY)

    with pytest.raises(ExternalServiceError):
        _releases(f"https://{NAME}:{public.port}")

    assert [url for _host, url in public.asked] == [RELEASES]
    assert public.sent == []


def test_discovery_reads_a_document_with_a_byte_order_mark(dns, serve, certificate):
    public = serve(PUBLIC, tls=certificate)
    dns[NAME] = [[PUBLIC]]
    status, headers, document = _discovery(f"https://{NAME}:{public.port}/tea")
    public.answers["/.well-known/tea"] = (status, headers, codecs.BOM_UTF8 + document)

    assert remote.connect(f"{NAME}:{public.port}").spec_version == "1.0.0"


@pytest.mark.parametrize("domain", [f"{NAME}/path", f"{NAME}?query", f"user@{NAME}#part"])
def test_discovery_reads_a_domain_and_nothing_else(domain):
    with pytest.raises(TeaDiscoveryError, match="Invalid domain"):
        remote.fetch_well_known(domain)


@override_settings(TEA_SUBSCRIPTION_ALLOW_PRIVATE_HOSTS=True)
def test_development_reads_a_plain_http_server_on_localhost(dns, serve):
    private = serve(PRIVATE)
    dns["localhost"] = [[PUBLIC_V6, PRIVATE]]

    assert _releases(f"http://localhost:{private.port}") == []


@override_settings(TEA_SUBSCRIPTION_ALLOW_PRIVATE_HOSTS=True)
def test_a_proxy_from_the_environment_is_used(dns, serve, monkeypatch):
    proxy = serve(PRIVATE)
    monkeypatch.setenv("HTTP_PROXY", f"http://{PRIVATE}:{proxy.port}")
    dns[NAME] = [[PUBLIC]]

    assert _releases(f"http://{NAME}") == []

    assert proxy.asked == [(NAME, f"http://{NAME}{RELEASES}")]


@override_settings(TEA_SUBSCRIPTION_ALLOW_PRIVATE_HOSTS=True)
def test_a_proxy_is_not_asked_for_a_refused_address(dns, serve, monkeypatch):
    proxy = serve(PRIVATE)
    monkeypatch.setenv("HTTP_PROXY", f"http://{PRIVATE}:{proxy.port}")
    dns[NAME] = [[PUBLIC], ["169.254.10.10"]]

    with pytest.raises(ExternalServiceError):
        _releases(f"http://{NAME}")

    assert proxy.connections == 0
