"""A time limit on each SQL statement of the web server, and of nothing else.

A statement that hangs holds a database connection for as long as it runs, long
after the edge gave its caller a 504. ``sbomify/asgi.py`` calls
``limit_statements_of_this_process``, and only the web server imports that.
Workers, migrations and management commands keep statements that take their time.

The limit is set with SQL once connected. As a libpq startup option it would
have PgBouncer refuse the connection.
"""

from __future__ import annotations

from typing import Any

from django.conf import settings
from django.db import connection as default_connection
from django.db.backends.base.base import BaseDatabaseWrapper
from django.db.backends.signals import connection_created


def _limit(connection: BaseDatabaseWrapper, **kwargs: Any) -> None:
    if connection.vendor != "postgresql" or settings.WEB_STATEMENT_TIMEOUT_SECONDS <= 0:
        return
    with connection.cursor() as cursor:
        # Only where nobody set one: a limit on the role or in DATABASE_URL is the operator's.
        cursor.execute(
            "SELECT set_config('statement_timeout', %s, false) WHERE current_setting('statement_timeout') = '0'",
            [f"{settings.WEB_STATEMENT_TIMEOUT_SECONDS}s"],
        )


def limit_statements_of_this_process() -> None:
    connection_created.connect(_limit, dispatch_uid="web_statement_timeout")


def lift_statement_timeout() -> None:
    """Undo the limit for the rest of this request, for a download that is one long statement.

    Its connection ends with the request, so no other one inherits this.
    ``RESET`` goes back to what the role or ``DATABASE_URL`` says.
    """
    if default_connection.vendor == "postgresql":
        with default_connection.cursor() as cursor:
            cursor.execute("RESET statement_timeout")
