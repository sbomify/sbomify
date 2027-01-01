"""The database connection checks the server certificate unless told not to."""

from __future__ import annotations

import dj_database_url
import pytest

from sbomify.settings import apply_db_tls

_POSTGRES = "django.db.backends.postgresql"


@pytest.fixture(autouse=True)
def _no_tls_environment(monkeypatch, tmp_path):
    for name in ("DATABASE_SSLMODE", "DATABASE_SSLROOTCERT", "PGSSLMODE", "PGSSLROOTCERT", "PGHOST"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    public_cas = tmp_path / "public-cas.pem"
    public_cas.touch()
    monkeypatch.setenv("SSL_CERT_FILE", str(public_cas))


def _options(host: str = "db.example.com", **options) -> dict:
    return apply_db_tls({"ENGINE": _POSTGRES, "HOST": host, "OPTIONS": options}).get("OPTIONS", {})


def _url_options(query: str = "") -> dict:
    return apply_db_tls(dict(dj_database_url.parse(f"postgres://u:p@db.example.com:5432/sbomify{query}")))["OPTIONS"]


def test_a_remote_database_is_verified_against_the_public_cas(tmp_path) -> None:
    expected = {"sslmode": "verify-full", "sslrootcert": str(tmp_path / "public-cas.pem")}
    assert _options() == expected
    assert _url_options() == expected


@pytest.mark.parametrize("host", ["sbomify-db", "localhost", "127.0.0.1", "::1"])
def test_a_database_on_the_same_host_is_plain(host, monkeypatch) -> None:
    monkeypatch.setenv("DATABASE_SSLROOTCERT", "/certs/ca.crt")
    assert _options(host) == {"sslmode": "disable"}


@pytest.mark.parametrize("host", ["", "/var/run/postgresql"])
def test_a_unix_socket_is_left_alone(host) -> None:
    assert _options(host) == {}


def test_pghost_counts_as_the_host(monkeypatch) -> None:
    monkeypatch.setenv("PGHOST", "db.example.com")
    assert _options("")["sslmode"] == "verify-full"


@pytest.mark.parametrize("mode", ["disable", "prefer", "require", "verify-ca"])
def test_the_operator_decides(mode, monkeypatch) -> None:
    """In the URL or in either variable, the mode stays as written and gets no CA it did not ask for."""
    assert _url_options(f"?sslmode={mode}") == {"sslmode": mode}
    for name in ("PGSSLMODE", "DATABASE_SSLMODE"):
        monkeypatch.setenv(name, mode)
        assert _options() == {"sslmode": mode}
        monkeypatch.delenv(name)


def test_the_url_wins_over_the_variables(monkeypatch) -> None:
    monkeypatch.setenv("DATABASE_SSLMODE", "disable")
    monkeypatch.setenv("DATABASE_SSLROOTCERT", "/certs/other.crt")
    assert _url_options("?sslmode=verify-ca&sslrootcert=/certs/url.crt") == {
        "sslmode": "verify-ca",
        "sslrootcert": "/certs/url.crt",
    }


def test_a_private_ca_replaces_the_public_ones(monkeypatch) -> None:
    monkeypatch.setenv("DATABASE_SSLROOTCERT", "/certs/ca.crt")
    assert _options() == {"sslmode": "verify-full", "sslrootcert": "/certs/ca.crt"}
    assert _url_options() == {"sslmode": "verify-full", "sslrootcert": "/certs/ca.crt"}


def test_a_ca_that_libpq_finds_by_itself_is_not_overridden(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("PGSSLROOTCERT", "/certs/ca.crt")
    assert _options() == {"sslmode": "verify-full"}

    monkeypatch.delenv("PGSSLROOTCERT")
    (tmp_path / ".postgresql").mkdir()
    (tmp_path / ".postgresql" / "root.crt").touch()
    assert _options() == {"sslmode": "verify-full"}


@pytest.mark.parametrize("engine", ["django.db.backends.sqlite3", "django.db.backends.mysql"])
def test_other_backends_get_no_libpq_options(engine) -> None:
    config = {"ENGINE": engine, "HOST": "db.example.com"}
    assert apply_db_tls(dict(config)) == config
