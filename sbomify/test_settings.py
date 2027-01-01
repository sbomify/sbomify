# Configure Dramatiq to use StubBroker for tests
from datetime import UTC, datetime

import dramatiq
from dramatiq.brokers.stub import StubBroker
from dramatiq.results import Results
from dramatiq.results.backends.stub import StubBackend

# Set up the StubBroker with a StubBackend for results
stub_broker = StubBroker()
stub_backend = StubBackend()
stub_broker.add_middleware(Results(backend=stub_backend))
dramatiq.set_broker(stub_broker)

# Mock Stripe settings for testing - set these before any other imports
import os

os.environ["STRIPE_API_KEY"] = "sk_test_dummy_key_for_ci"
os.environ["STRIPE_SECRET_KEY"] = "sk_test_dummy_key_for_ci"
os.environ["STRIPE_PUBLISHABLE_KEY"] = "pk_test_dummy_key_for_ci"
os.environ["STRIPE_BILLING_URL"] = "https://billing.stripe.com/test"
os.environ["STRIPE_WEBHOOK_SECRET"] = "whsec_test_webhook_secret_key"

# Mock trial period settings
os.environ["TRIAL_PERIOD_DAYS"] = "14"
os.environ["TRIAL_ENDING_NOTIFICATION_DAYS"] = "3"

# Disable PostHog analytics in tests
os.environ["POSTHOG_API_KEY"] = ""
os.environ["TELEMETRY_ENABLED"] = "False"

# Mock email settings
os.environ["DEFAULT_FROM_EMAIL"] = "test@sbomify.com"
EMAIL_SUBJECT_PREFIX = "[sbomify] "


# Import settings in a way that ensures they are loaded immediately

from .settings import *  # NOQA
from .settings import BASE_DIR  # Import BASE_DIR explicitly

# settings.py applies production cookie/transport hardening under `if not DEBUG:`, and
# tests run with DEBUG=False — so relax the transport-level settings that the HTTP test
# client cannot satisfy (SECURE_SSL_REDIRECT would 301 every request; secure cookies
# aren't sent over the test client's http). CSRF enforcement itself is exercised
# explicitly via Client(enforce_csrf_checks=True) in the conformance tests.
SECURE_SSL_REDIRECT = False
SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False
SECURE_HSTS_SECONDS = 0

# Override django_dramatiq settings to use StubBroker
# This prevents django_dramatiq from attempting to connect to Redis during tests
# This MUST come after the settings import to properly override the Redis settings
DRAMATIQ_BROKER = {
    "BROKER": "dramatiq.brokers.stub.StubBroker",
    "OPTIONS": {},
    "MIDDLEWARE": [
        "dramatiq.middleware.Callbacks",
        "dramatiq.middleware.Retries",
        "dramatiq.middleware.TimeLimit",
        "django_dramatiq.middleware.DbConnectionsMiddleware",
        "sbomify.dramatiq_middleware.BackendOutageMiddleware",
    ],
}

DRAMATIQ_RESULT_BACKEND = {
    "BACKEND": "dramatiq.results.backends.stub.StubBackend",
    "BACKEND_OPTIONS": {},
}

# Ensure allauth apps are included in INSTALLED_APPS
if "allauth" not in INSTALLED_APPS:
    INSTALLED_APPS.extend(
        ["allauth", "allauth.account", "allauth.socialaccount", "allauth.socialaccount.providers.openid_connect"]
    )

# Database configuration: Use PostgreSQL if test env vars are set, otherwise SQLite in-memory
if os.environ.get("TEST_DATABASE_HOST"):
    # PostgreSQL for E2E tests (Docker environment)
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": os.environ.get("TEST_DATABASE_NAME", "sbomify_test"),
            "USER": os.environ.get("TEST_DATABASE_USER", "sbomify_test"),
            "PASSWORD": os.environ.get("TEST_DATABASE_PASSWORD", "sbomify_test"),
            "HOST": os.environ.get("TEST_DATABASE_HOST", "localhost"),
            "PORT": os.environ.get("TEST_DATABASE_PORT", "5432"),
            "ATOMIC_REQUESTS": False,
        }
    }
else:
    # SQLite in-memory for local unit/integration tests
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": ":memory:",
            "ATOMIC_REQUESTS": True,
        }
    }

EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"

# PBKDF2 at Django's default work factor costs 0.13 s per hash on CI hardware,
# and the fixtures set a password for nearly every user they build. That is the
# single largest line item in a suite run: measured against the real hasher the
# same 769 tests spend minutes doing key stretching that proves nothing about
# this application. Tests need a hash that round-trips, not one that resists an
# offline attack, so use the cheapest one Django ships.
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]

# Override signed URL salt for testing (required)
SIGNED_URL_SALT = "test-signed-url-salt-unique-per-installation"

SECRET_KEY = "django-insecure-test-key-do-not-use-in-production"  # nosec B105 - This is a test-only key
# Set, so that every test that stores a credential goes through the encryption.
CREDENTIAL_ENCRYPTION_KEY = "test-only-test-only-test-only-test-only-abc="  # nosec B105

# Object storage settings
STORAGE_BACKEND = "s3"

# Mock AWS settings for testing
AWS_REGION = "test-region"
AWS_ENDPOINT_URL_S3 = "http://test-s3.localhost"
AWS_MEDIA_ACCESS_KEY_ID = "test-key"  # nosec B105
AWS_MEDIA_SECRET_ACCESS_KEY = "test-secret"  # nosec B105
AWS_MEDIA_STORAGE_BUCKET_NAME = "test-media-bucket"
AWS_MEDIA_STORAGE_BUCKET_URL = "http://test-s3.localhost/test-media-bucket"
AWS_SBOMS_ACCESS_KEY_ID = "test-key"  # nosec B105
AWS_SBOMS_SECRET_ACCESS_KEY = "test-secret"  # nosec B105
AWS_SBOMS_STORAGE_BUCKET_NAME = "test-sboms-bucket"
AWS_SBOMS_STORAGE_BUCKET_URL = "http://test-s3.localhost/test-sboms-bucket"
AWS_DOCUMENTS_ACCESS_KEY_ID = "test-key"  # nosec B105
AWS_DOCUMENTS_SECRET_ACCESS_KEY = "test-secret"  # nosec B105
AWS_DOCUMENTS_STORAGE_BUCKET_NAME = "test-documents-bucket"
AWS_DOCUMENTS_STORAGE_BUCKET_URL = "http://test-s3.localhost/test-documents-bucket"

APP_BASE_URL = "http://localhost:8001"
TRUST_CENTER_DOMAIN = ""  # Opt-in per test via @override_settings(TRUST_CENTER_DOMAIN="trustcenters.test")

# Static files configuration
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "sbomify" / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"

# Add WhiteNoise compression for test similarity
STORAGES = {
    "staticfiles": {
        "BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage",
    },
}

# Django Vite test settings.
#
# ``manifest.json`` is a ``bun run build`` artifact and is gitignored, so a clean
# checkout does not have one. With ``dev_mode: False`` and no manifest, every
# test that renders a template fails with ``DjangoViteAssetNotFoundError`` —
# around 200 of them, spread across billing, compliance, core, teams, sboms and
# documents, all with an error that says nothing about the real cause.
#
# So: use the built manifest when it exists (CI builds assets, and that path
# exercises what production actually serves), and fall back to dev mode when it
# does not. Dev mode emits dev-server URLs without consulting a manifest, which
# is enough for tests that assert on rendered content — no test asserts on
# asset URLs. The suite is then green straight from a clone.
_VITE_MANIFEST = BASE_DIR / "sbomify" / "static" / "dist" / "manifest.json"

DJANGO_VITE = {
    "default": {
        "dev_mode": not _VITE_MANIFEST.exists(),
        "dev_server_host": "127.0.0.1",
        "dev_server_port": 5170,
        "manifest_path": str(_VITE_MANIFEST),
        "static_url_prefix": "dist/",
    }
}

# Ensure WhiteNoise is configured
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "sbomify.apps.core.backend_unavailable.BackendUnavailableMiddleware",
    "sbomify.apps.core.stale_cache.TrustCenterStaleCacheMiddleware",
    "sbomify.apps.access_tokens.throttling.RateLimitHeadersMiddleware",
    "sbomify.apps.core.middleware.DynamicHostValidationMiddleware",
    "sbomify.apps.core.middleware.CustomDomainContextMiddleware",
    "sbomify.apps.core.middleware.RealIPMiddleware",
    "sbomify.apps.core.middleware.GzipRequestDecompressionMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "sbomify.apps.core.middleware.RenamedSessionKeysMiddleware",
    "django.middleware.common.CommonMiddleware",
    "sbomify.apps.core.middleware.BearerAuthCsrfExemptMiddleware",
    "sbomify.apps.core.middleware.ApiVersionDeprecationMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "sbomify.apps.audit.middleware.AuditMiddleware",
    "sbomify.apps.core.middleware.TrustCenterSessionScopeMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "allauth.account.middleware.AccountMiddleware",
    "sbomify.apps.core.middleware.IdentityProviderUnavailableMiddleware",
]

# This module builds its own MIDDLEWARE rather than importing the real one, so
# anything added there has to be added here too or it goes untested. The v1
# sunset dates are fixed rather than copied from settings for the same reason a
# test never reads the clock: the assertion should not change meaning on the
# day the real sunset is moved.
API_V1_DEPRECATED_ON = datetime(2026, 8, 26, tzinfo=UTC)
API_V1_SUNSET = None

# Configure ALLOWED_HOSTS for tests
# Use wildcard - DynamicHostValidationMiddleware handles validation
ALLOWED_HOSTS = ["*"]

# Run tests without Django Debug Toolbar middleware to avoid djdt namespace errors.
# (Debug Toolbar middleware is not included in the MIDDLEWARE list above.)

SITE_URL = "http://testserver"

INVITATION_EXPIRY_DAYS = 7

# Use local memory cache for testing
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "unique-snowflake",
    },
    # Same LOCATION as default, so the two aliases share one LocMemCache store
    # and a test that clears the default alias still clears the throttle's
    # window. In production they are the same Redis but differ in whether a
    # connection failure is swallowed, which is not a distinction tests make.
    "throttle": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "unique-snowflake",
    },
}

# Effectively unlimited so the per-token throttle (#1060) doesn't trip existing API
# tests under the per-process LocMemCache; throttle behavior is tested explicitly.
API_TOKEN_RATE_LIMIT = "1000000/min"
API_TOKEN_HEAVY_RATE_LIMIT = "1000000/min"

# Disable TEA response caching during tests. LocMemCache lacks
# ``delete_pattern``, so workspace-scoped cache invalidation is a no-op
# under tests; switching off the cache keeps API responses fresh and
# avoids stale-read failures in mutation-then-read scenarios.
TEA_CACHE_TTL = 0
# Tests that talk to a live_server opt in with override_settings.
TEA_SUBSCRIPTION_ALLOW_PRIVATE_HOSTS = False

TESTING = True
PLAYWRIGHT_DJANGO_HOST = os.environ.get("PLAYWRIGHT_DJANGO_HOST", "host.docker.internal")
PLAYWRIGHT_CDP_ENDPOINT = os.environ.get("PLAYWRIGHT_CDP_ENDPOINT", "http://localhost:9222")

# Django flushes a transactional test's database with TRUNCATE, which the audit
# log refuses in production. Every other guard on the table stays installed;
# test_db_guards installs this one in a transaction to prove it holds.
AUDIT_LOG_BLOCK_TRUNCATE = False
