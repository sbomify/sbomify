"""Checks on addresses sbomify connects to when a user chose the host."""

import ipaddress
import socket
from collections.abc import Callable, Mapping
from functools import partial
from typing import Any, cast

import requests
from requests.adapters import HTTPAdapter
from requests.utils import select_proxy
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool
from urllib3.exceptions import NewConnectionError
from urllib3.util.connection import create_connection

from sbomify.apps.core.domain.exceptions import DomainError

# Public IPv6 unicast is all allocated from this block. Outside it, is_global
# still passes NAT64 and site-local addresses, which lead into private networks.
IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")


def is_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether a connection to this address stays on the public internet."""
    # is_global also passes multicast.
    return address.is_global and not address.is_multicast and (address.version == 4 or address in IPV6_GLOBAL_UNICAST)


class _CheckedConnection(HTTPConnection):
    """Connects only to the addresses ``check`` returns, in order.

    The Host header and the certificate check still use the host's name.
    """

    def __init__(self, *args: Any, check: Callable[[], list[str]], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.check = check

    def _new_conn(self) -> socket.socket:
        try:
            addresses = self.check()
        except DomainError as exc:
            raise NewConnectionError(self, str(exc)) from exc
        error: OSError | None = None
        for address in addresses:
            try:
                return create_connection((address, self.port), self.timeout, self.source_address, self.socket_options)
            except OSError as exc:
                error = exc
        raise NewConnectionError(self, f"Failed to establish a new connection: {error}") from error


class _CheckedHTTPSConnection(_CheckedConnection, HTTPSConnection):
    pass


class CheckedAdapter(HTTPAdapter):
    """Sends a requests session's traffic only to addresses that passed ``check``.

    ``check`` takes a URL and returns the addresses it may connect to, or raises a
    DomainError. It runs each time a connection is opened, the hops of a redirect
    included, and a failed check is retried like a failed connection. A request
    through a proxy is checked before it is sent.
    """

    def __init__(self, check: Callable[[str], list[str]], **kwargs: Any) -> None:
        self.check = check
        super().__init__(**kwargs)

    def get_connection_with_tls_context(
        self,
        request: requests.PreparedRequest,
        verify: bool | str | None,
        proxies: Mapping[str, str] | None = None,
        cert: tuple[str, str] | str | None = None,
    ) -> HTTPConnectionPool:
        url = request.url or ""
        pool = cast(HTTPConnectionPool, super().get_connection_with_tls_context(request, verify, proxies, cert))
        if not select_proxy(url, proxies):
            pool.ConnectionCls = _CheckedHTTPSConnection if pool.scheme == "https" else _CheckedConnection
            pool.conn_kw["check"] = partial(self.check, url)
            return pool
        try:
            self.check(url)
        except DomainError as exc:
            raise requests.ConnectionError(exc, request=request) from exc
        return pool
