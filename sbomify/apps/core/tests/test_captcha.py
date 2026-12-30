"""The CAPTCHA check: one contract, whichever provider the install configures."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest
import requests

from sbomify.apps.core import captcha


@pytest.fixture
def no_keys(settings):
    settings.CAPTCHA_PROVIDER = ""
    settings.CAPTCHA_SITE_KEY = ""
    settings.CAPTCHA_SECRET_KEY = ""
    settings.TURNSTILE_SITE_KEY = ""
    settings.TURNSTILE_SECRET_KEY = ""
    return settings


@pytest.fixture
def answer(monkeypatch):
    """Stand in for the provider's siteverify endpoint."""
    calls: list[tuple[str, dict]] = []

    def reply(body: object):
        def post(url, data, **kwargs):
            calls.append((url, dict(data)))
            if isinstance(body, requests.RequestException):
                raise body
            response = MagicMock()
            response.json.side_effect = (lambda: body) if not isinstance(body, Exception) else body
            return response

        monkeypatch.setattr(captcha, "post_form", post)
        return calls

    return reply


def test_nothing_configured_means_no_captcha(no_keys):
    assert captcha.active() is None
    assert captcha.configured() is False
    assert captcha.verify("token", "203.0.113.1") is False


def test_the_existing_turnstile_keys_configure_turnstile(no_keys):
    no_keys.TURNSTILE_SITE_KEY, no_keys.TURNSTILE_SECRET_KEY = "site", "secret"
    provider, site_key = captcha.active()
    assert (provider.name, site_key) == ("turnstile", "site")


@pytest.mark.parametrize(
    ("name", "verify_url", "field"),
    [
        ("turnstile", "https://challenges.cloudflare.com/turnstile/v0/siteverify", "cf-turnstile-response"),
        ("hcaptcha", "https://api.hcaptcha.com/siteverify", "h-captcha-response"),
        ("recaptcha", "https://www.google.com/recaptcha/api/siteverify", "g-recaptcha-response"),
    ],
)
def test_each_provider_verifies_through_the_same_contract(name, verify_url, field, no_keys, answer):
    no_keys.CAPTCHA_PROVIDER, no_keys.CAPTCHA_SITE_KEY, no_keys.CAPTCHA_SECRET_KEY = name, "site", "secret"
    calls = answer({"success": True})

    provider, _ = captcha.active()
    assert provider.response_field == field
    assert captcha.verify("token", "203.0.113.1") is True
    assert calls == [(verify_url, {"secret": "secret", "response": "token", "remoteip": "203.0.113.1"})]


def test_an_unknown_provider_is_not_configured(no_keys):
    no_keys.CAPTCHA_PROVIDER, no_keys.CAPTCHA_SITE_KEY, no_keys.CAPTCHA_SECRET_KEY = "nope", "site", "secret"
    assert captcha.configured() is False


def test_a_provider_without_both_keys_is_not_configured(no_keys):
    no_keys.CAPTCHA_PROVIDER, no_keys.CAPTCHA_SITE_KEY = "hcaptcha", "site"
    assert captcha.configured() is False


@pytest.mark.parametrize(
    "body",
    [
        {"success": False},
        {},
        ["not", "a", "dict"],
        json.JSONDecodeError("bad", "", 0),
        requests.ConnectionError("down"),
    ],
)
def test_anything_but_a_clear_success_fails_closed(body, no_keys, answer):
    no_keys.TURNSTILE_SITE_KEY, no_keys.TURNSTILE_SECRET_KEY = "site", "secret"
    answer(body)
    assert captcha.verify("token", "203.0.113.1") is False


def test_an_empty_token_never_reaches_the_provider(no_keys, answer):
    no_keys.TURNSTILE_SITE_KEY, no_keys.TURNSTILE_SECRET_KEY = "site", "secret"
    calls = answer({"success": True})
    assert captcha.verify("", "203.0.113.1") is False
    assert calls == []
