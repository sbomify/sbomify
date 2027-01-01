from __future__ import annotations

from django.apps import AppConfig
from django.core.exceptions import ImproperlyConfigured

# Secrets anyone can read in this repository, and how to replace each: the
# docker-compose.yml fallbacks, and the placeholders in .env.example and in the
# quick start and variable lists of docs/deployment.md.
_PUBLISHED_SECRETS = {
    "SECRET_KEY": (
        {
            "django-insecure-your-development-secret-key-here-CHANGE-ME!",
            "change-me-in-production",
            "PASTE_GENERATED_SECRET_HERE",
            "your-generated-secret-key",
        },
        "set it to the output of `openssl rand -base64 32`. Everyone has to sign in again, and personal access "
        "tokens have to be created again.",
    ),
    "SIGNED_URL_SALT": (
        {"django-insecure-signed-url-salt-CHANGE-ME!", "PASTE_GENERATED_SALT_HERE", "your-generated-salt"},
        "set it to the output of `openssl rand -base64 32`. Download links already handed out stop working.",
    ),
    "KEYCLOAK_CLIENT_SECRET": (
        {"dev-client-secret", "your-secret", "secret"},
        "set it, or OIDC_CLIENT_SECRET, to the client secret at your identity provider. If the client there uses "
        "this same value, generate a new one there first.",
    ),
    "DATABASE_PASSWORD": (
        {"sbomify", "PASTE_GENERATED_PASSWORD_HERE", "your-generated-password", "password"},
        "on a new install whose database has never started, set it to the output of `openssl rand -hex 32`. An "
        "existing database keeps the password it was created with, and setting only the variable locks sbomify out "
        "of it. Change it there first. For the bundled database, this asks for the new password and touches no "
        "data:\n"
        "    docker compose exec sbomify-db psql -U {USER} -d {NAME} -c '\\password'\n"
        "  Then set DATABASE_PASSWORD to the same value.",
    ),
}


class CoreConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "sbomify.apps.core"
    label = "core"

    def ready(self) -> None:
        self._refuse_published_secrets()

        # Import signals + cron to register them with Django and Dramatiq.
        # Without importing cron here the `purge_soft_deleted_users` actor is
        # never registered with the dramatiq worker, so messages from the
        # scheduler container would accumulate undelivered.
        import atexit

        import sbomify.apps.core.cron  # noqa: F401
        import sbomify.apps.core.signals  # noqa: F401
        import sbomify.apps.core.tasks  # noqa: F401
        from sbomify.apps.core.posthog_service import shutdown

        atexit.register(shutdown)

        # allauth builds the OpenID Connect provider's URLs from a fixed
        # adapter class, so client_class is the seam it leaves for choosing a
        # client. Pointing it at ours is what stops the authorize URL spelling
        # its scope separators with a character that only means a space under
        # form-urlencoding rules.
        from allauth.socialaccount.providers.openid_connect.views import OpenIDConnectOAuth2Adapter

        from sbomify.apps.core.adapters import SpaceEncodedOAuth2Client, cached_openid_config, keep_id_token

        OpenIDConnectOAuth2Adapter.client_class = SpaceEncodedOAuth2Client
        OpenIDConnectOAuth2Adapter.complete_login = keep_id_token(OpenIDConnectOAuth2Adapter.complete_login)

        # The same fixed adapter class leaves no seam for the discovery
        # document, which allauth re-reads from Keycloak on every single
        # sign-in. Backing it with the shared cache is what stops a blip at
        # the identity provider from turning into a 500 on the login URL.
        OpenIDConnectOAuth2Adapter.openid_config = property(cached_openid_config)

        self._validate_storage_credentials()

    @staticmethod
    def _refuse_published_secrets() -> None:
        """Stop a production start on a secret published in this repository.

        Only for a start from docker-compose.yml, which falls back to all four
        and alone sets AM_I_IN_DOCKER_CONTAINER. An image build has no secrets
        to check, and the Helm chart does not render without its own. A start
        by other means still falls back to the published SIGNED_URL_SALT, in
        settings.py. That is not refused here: a signed link needs SECRET_KEY
        too, which has no fallback there.
        """
        import os

        from django.conf import settings

        if settings.DEBUG or settings.LOCAL_DEV or "AM_I_IN_DOCKER_CONTAINER" not in os.environ:
            return

        database = settings.DATABASES["default"]
        current = {
            "SECRET_KEY": settings.SECRET_KEY,
            "SIGNED_URL_SALT": settings.SIGNED_URL_SALT,
            "KEYCLOAK_CLIENT_SECRET": settings.KEYCLOAK_CLIENT_SECRET,
            "DATABASE_PASSWORD": database["PASSWORD"],
        }
        # The compose fallback for SECRET_KEY carries literal quotes.
        steps = [
            f"- {name}: {how_to_replace.format_map(database)}"
            for name, (values, how_to_replace) in _PUBLISHED_SECRETS.items()
            if current[name].strip('"') in values
        ]
        if steps:
            raise ImproperlyConfigured(
                "sbomify does not start in production on a secret that is published in its repository. "
                "Replace these:\n" + "\n".join(steps) + "\n"
                "Put the values in the file that has your other settings, override.env or .env. If they are already "
                "there, this start did not read that file. Compose reads .env by itself, and override.env only with "
                "`--env-file ./override.env`, which replaces .env: a setting that is only in .env then goes back to "
                "its default. "
                "For development, add docker-compose.dev.yml (./bin/developer_mode.sh start). "
                'See "Upgrading from default secrets" in docs/deployment.md.'
            )

    @staticmethod
    def _validate_storage_credentials() -> None:
        import os

        from django.conf import settings

        from sbomify.apps.core.object_store import _VALID_BUCKET_TYPES

        if getattr(settings, "STORAGE_BACKEND", "s3") != "s3":
            return

        for bucket_type in _VALID_BUCKET_TYPES:
            access_key = getattr(settings, f"AWS_{bucket_type}_ACCESS_KEY_ID", None) or None
            secret_key = getattr(settings, f"AWS_{bucket_type}_SECRET_ACCESS_KEY", None) or None
            if (access_key is None) != (secret_key is None):
                raise ValueError(
                    f"AWS_{bucket_type}_ACCESS_KEY_ID and AWS_{bucket_type}_SECRET_ACCESS_KEY "
                    f"must both be set or both be empty"
                )

        # The documents credentials fall back to the SBOMs ones per variable, so
        # supplying only the access key resolves to a pair that looks complete
        # and is not: the documents key alongside the SBOMs secret. The loop
        # above reads the resolved settings and cannot see that, so ask the
        # environment what was actually provided. MEDIA and SBOMS have no
        # fallback and need no equivalent.
        doc_access = os.environ.get("AWS_DOCUMENTS_ACCESS_KEY_ID") or None
        doc_secret = os.environ.get("AWS_DOCUMENTS_SECRET_ACCESS_KEY") or None
        if (doc_access is None) != (doc_secret is None):
            raise ValueError(
                "AWS_DOCUMENTS_ACCESS_KEY_ID and AWS_DOCUMENTS_SECRET_ACCESS_KEY must both be "
                "set or both be empty. Setting only one pairs it with the SBOMs credential it "
                "falls back to, which will fail against the documents bucket."
            )
