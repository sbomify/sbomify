"""A download token is good for its own payload, for a limited time, and for nothing that was changed."""

import pytest

from sbomify.apps.sboms.utils import SIGNED_URL_MAX_AGE, get_signer, make_download_token, verify_download_token


def test_a_token_gives_back_what_it_was_made_for():
    payload = verify_download_token(make_download_token("sbom-one", "42"))

    assert (payload["sbom_id"], payload["user_id"]) == ("sbom-one", "42")


def test_a_token_stops_working_when_it_is_too_old(mocker):
    clock = mocker.patch("time.time", return_value=1_000_000.0)
    token = make_download_token("sbom-one", "42")

    clock.return_value += SIGNED_URL_MAX_AGE - 1
    assert verify_download_token(token) is not None
    clock.return_value += 2
    assert verify_download_token(token) is None


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda token: "", id="empty"),
        pytest.param(lambda token: token.rsplit(":", 1)[0], id="signature taken off"),
        pytest.param(lambda token: token[:-1], id="cut off"),
        pytest.param(lambda token: "x" + token, id="changed payload"),
        pytest.param(lambda token: get_signer().sign("not a payload"), id="signed text that is no payload"),
    ],
)
def test_a_changed_token_is_refused(change):
    assert verify_download_token(change(make_download_token("sbom-one", "42"))) is None
