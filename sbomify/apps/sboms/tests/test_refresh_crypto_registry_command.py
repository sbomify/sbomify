"""refresh_crypto_registry replaces the vendored registry only with one that can be used."""

import json
from io import BytesIO, StringIO
from urllib.error import URLError

import pytest
from django.core.management import CommandError, call_command

from sbomify.apps.sboms import crypto_registry
from sbomify.apps.sboms.management.commands import refresh_crypto_registry as command

ALGORITHMS = [{"family": "ML-KEM"}, {"family": "AES"}]
CURVES = [{"name": "nist", "curves": [{"name": "P-256", "oid": "1.2.3"}, {"name": "P-384"}]}]
OLD = json.dumps({"lastUpdated": "2025-01-01", "algorithms": ALGORITHMS[:1], "ellipticCurves": CURVES}).encode()


@pytest.fixture
def vendored(tmp_path, monkeypatch):
    """A copy of the registry for the test to replace. The tables read from it are forgotten afterwards."""
    path = tmp_path / "registry.json"
    path.write_bytes(OLD)
    monkeypatch.setattr(crypto_registry, "_DATA_PATH", path)
    crypto_registry._tables.cache_clear()
    yield path
    crypto_registry._tables.cache_clear()


@pytest.fixture
def published(monkeypatch):
    """What the registry's site answers."""

    def answer(body: bytes | Exception) -> None:
        def urlopen(url, timeout):
            assert url.startswith("https://cyclonedx.org/")
            if isinstance(body, Exception):
                raise body
            return BytesIO(body)

        monkeypatch.setattr(command, "urlopen", urlopen)

    return answer


def test_a_new_registry_is_stored_as_published_and_used_at_once(vendored, published):
    new = json.dumps({"lastUpdated": "2026-06-01", "algorithms": ALGORITHMS, "ellipticCurves": CURVES}, indent=3)
    published(new.encode())
    assert crypto_registry.normalize_family("aes") is None
    out = StringIO()

    call_command("refresh_crypto_registry", stdout=out)

    assert vendored.read_text() == new
    assert crypto_registry.normalize_family("aes") == "AES"
    assert "lastUpdated 2025-01-01 -> 2026-06-01 (2 families, 2 curves)" in out.getvalue()


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"<html>Moved</html>", "not JSON"),
        (b"[]", "missing algorithms/ellipticCurves"),
        (json.dumps({"algorithms": ALGORITHMS}).encode(), "missing algorithms/ellipticCurves"),
        (json.dumps({"ellipticCurves": CURVES}).encode(), "missing algorithms/ellipticCurves"),
        (json.dumps({"algorithms": [], "ellipticCurves": CURVES}).encode(), "empty lookup tables"),
        (json.dumps({"algorithms": ALGORITHMS, "ellipticCurves": []}).encode(), "empty lookup tables"),
        # The keys are there, but no entry has the shape the lookups read.
        (json.dumps({"algorithms": [{"name": "AES"}], "ellipticCurves": CURVES}).encode(), "empty lookup tables"),
    ],
    ids=["html", "a list", "no curves key", "no algorithms key", "no algorithms", "no curves", "another shape"],
)
def test_an_answer_that_is_no_usable_registry_is_refused_and_the_old_one_stays(vendored, published, body, message):
    published(body)

    with pytest.raises(CommandError, match=message):
        call_command("refresh_crypto_registry", stdout=StringIO())

    assert vendored.read_bytes() == OLD


def test_an_outage_leaves_the_old_registry(vendored, published):
    published(URLError("connection refused"))

    # How the outage is reported is open. That the command fails and keeps the file is not.
    with pytest.raises((URLError, CommandError)):
        call_command("refresh_crypto_registry", stdout=StringIO())

    assert vendored.read_bytes() == OLD
