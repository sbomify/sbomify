"""Credentials of other services that sbomify has to keep, encrypted in the database.

The key is ``CREDENTIAL_ENCRYPTION_KEY``, which lives outside the database. New
values are encrypted with it. ``CREDENTIAL_ENCRYPTION_KEY_FALLBACK`` only reads,
so a key can be replaced without losing what the old one encrypted.

Without a key a value is stored as it is. A key derived from ``SECRET_KEY`` would
look safer and is not: replacing ``SECRET_KEY`` would lose every credential, and
an upgrade would write values that the previous release, still running during the
rollout or started again by a rollback, cannot read. Encryption therefore starts
when the operator sets the key, and a system check says so until then.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.core import checks
from django.core.exceptions import ImproperlyConfigured
from django.db import models

if TYPE_CHECKING:
    _TextField = models.TextField[str, str]
else:
    _TextField = models.TextField

# Tells an encrypted value from one stored before there was a key.
_PREFIX = "fernet:"

# ``openssl rand -base64 32`` writes the standard alphabet, Fernet reads the URL-safe one.
_URL_SAFE = str.maketrans("+/", "-_")


class UnreadableCredential(str):
    """A stored value that none of the configured keys can decrypt.

    Holds the encrypted text, so saving the row again keeps it. Reading the row
    does not raise, because most pages never use the credential. The code that
    would send it somewhere has to check for this type first.
    """


def cipher() -> MultiFernet | None:
    """The configured keys, the one that encrypts first, or None without any."""
    try:
        fernets = [
            Fernet(secret_key.translate(_URL_SAFE))
            for secret_key in (settings.CREDENTIAL_ENCRYPTION_KEY, settings.CREDENTIAL_ENCRYPTION_KEY_FALLBACK)
            if secret_key
        ]
    except ValueError:
        # From None: the original traceback holds the key.
        raise ImproperlyConfigured(
            "CREDENTIAL_ENCRYPTION_KEY and CREDENTIAL_ENCRYPTION_KEY_FALLBACK must each be empty or the output of "
            "`openssl rand -base64 32`."
        ) from None
    return MultiFernet(fernets) if fernets else None


def encrypt(secret: str) -> str:
    """``secret`` as it goes into the database."""
    if secret and settings.CREDENTIAL_ENCRYPTION_KEY and (fernet := cipher()):
        return _PREFIX + fernet.encrypt(secret.encode()).decode()
    return secret


def decrypt(stored: str) -> str:
    """The credential in ``stored``, or an ``UnreadableCredential``."""
    if not stored.startswith(_PREFIX):
        return stored
    fernet = cipher()
    if fernet is None:
        return UnreadableCredential(stored)
    try:
        return fernet.decrypt(stored.removeprefix(_PREFIX)).decode()
    except InvalidToken:
        return UnreadableCredential(stored)


class EncryptedTextField(_TextField):
    """Text that is encrypted in the database and plain on the instance."""

    def deconstruct(self) -> Any:
        # The column is ordinary text. Migrations say so, and turning a
        # TextField into this one needs none.
        name, _path, args, kwargs = super().deconstruct()
        return name, "django.db.models.TextField", args, kwargs

    def from_db_value(self, value: str | None, expression: Any, connection: Any) -> str | None:
        return None if value is None else decrypt(value)

    def get_prep_value(self, value: Any) -> Any:
        value = super().get_prep_value(value)
        return value if value is None or isinstance(value, UnreadableCredential) else encrypt(value)

    def get_lookup(self, lookup_name: str) -> Any:
        # The same value encrypts to a different text every time, so comparing
        # in the query never matches. This makes such a filter an error.
        return super().get_lookup(lookup_name) if lookup_name == "isnull" else None


@checks.register(checks.Tags.security)
def check_encryption_key(**kwargs: Any) -> list[checks.CheckMessage]:
    if settings.CREDENTIAL_ENCRYPTION_KEY or settings.DEBUG:
        return []
    return [
        checks.Warning(
            "CREDENTIAL_ENCRYPTION_KEY is not set, so the credentials of connected services are stored unencrypted.",
            hint='See "Encrypting stored credentials" in docs/deployment.md.',
            id="sbomify.W001",
        )
    ]
