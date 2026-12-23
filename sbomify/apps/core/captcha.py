"""A CAPTCHA check that does not care which provider an install uses.

Turnstile, hCaptcha and reCAPTCHA all verify the same way: the widget puts a
token in the form, and the server posts ``secret``, ``response`` and
``remoteip`` to the provider's siteverify URL and reads ``success`` back. So a
provider is only a row of facts, and the install picks one with
``CAPTCHA_PROVIDER``. An install that set only the older ``TURNSTILE_*`` keys
gets Turnstile.

There is no bypass. A form that needs a CAPTCHA must refuse to run when
:func:`configured` is false, rather than skip the check.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

import requests
from django.conf import settings

from sbomify.apps.core.integrations.http import post_form
from sbomify.logging import getLogger

logger = getLogger(__name__)


@dataclass(frozen=True)
class Provider:
    name: str
    script: str
    widget_class: str
    response_field: str
    verify_url: str


PROVIDERS = {
    provider.name: provider
    for provider in (
        Provider(
            "turnstile",
            "https://challenges.cloudflare.com/turnstile/v0/api.js",
            "cf-turnstile",
            "cf-turnstile-response",
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        ),
        Provider(
            "hcaptcha",
            "https://js.hcaptcha.com/1/api.js",
            "h-captcha",
            "h-captcha-response",
            "https://api.hcaptcha.com/siteverify",
        ),
        Provider(
            "recaptcha",
            "https://www.google.com/recaptcha/api.js",
            "g-recaptcha",
            "g-recaptcha-response",
            "https://www.google.com/recaptcha/api/siteverify",
        ),
    )
}


def _keys() -> tuple[str, str, str]:
    """The provider name and its site and secret keys, as the install set them."""
    name = settings.CAPTCHA_PROVIDER.strip().lower()
    site, secret = settings.CAPTCHA_SITE_KEY, settings.CAPTCHA_SECRET_KEY
    if name in ("", "turnstile") and not (site and secret):
        name, site, secret = "turnstile", settings.TURNSTILE_SITE_KEY, settings.TURNSTILE_SECRET_KEY
    return name, site, secret


def active() -> tuple[Provider, str] | None:
    """The configured provider and the site key its widget needs, or ``None``."""
    name, site, secret = _keys()
    provider = PROVIDERS.get(name)
    if provider is None or not (site and secret):
        return None
    return provider, site


def configured() -> bool:
    return active() is not None


def verify(token: str, remote_ip: str) -> bool:
    """True only when the provider clearly says the token is good.

    A refusal, an answer that does not parse and a provider that cannot be
    reached all count as a failed check.
    """
    if not token or (found := active()) is None:
        return False
    provider = found[0]
    try:
        body = post_form(
            provider.verify_url, data={"secret": _keys()[2], "response": token, "remoteip": remote_ip}
        ).json()
    except (requests.RequestException, json.JSONDecodeError, ValueError):
        logger.warning("CAPTCHA check against %s did not complete", provider.name, exc_info=True)
        return False
    return isinstance(body, dict) and body.get("success") is True
