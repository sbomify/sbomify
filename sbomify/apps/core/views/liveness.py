import time

from django.http import HttpRequest, HttpResponse
from django.views import View
from health_check.db.backends import DatabaseBackend as DatabaseWriteCheck
from health_check.views import HealthCheckView


class LivenessView(View):
    """Whether this process can answer HTTP at all, for the reverse proxy.

    Deliberately checks nothing else. The database check at ``/UuPha8mu/`` is
    for monitoring: as the proxy's health check, one database blip marked every
    backend down and turned each request, cached Trust Center pages included,
    into a 503 at the proxy before the application could answer it.
    """

    http_method_names = ["get", "head"]

    def get(self, request: HttpRequest) -> HttpResponse:
        return HttpResponse("OK", content_type="text/plain")


liveness = LivenessView.as_view()


class DatabaseBackend(DatabaseWriteCheck):  # type: ignore[misc]
    """The database check for monitoring, which reuses a passed check for five seconds.

    Each check writes to the database three times, and the path is public. A
    success is remembered per process. A failure never is, so the next request
    asks again. Requests that arrive while a check still runs make their own: a
    lock would queue them behind a database that is down. The class name is the
    label in the JSON answer.
    """

    _passed_at = float("-inf")

    def check_status(self) -> None:
        if time.monotonic() - DatabaseBackend._passed_at < 5:
            return
        super().check_status()
        DatabaseBackend._passed_at = time.monotonic()


database_health = HealthCheckView.as_view(checks=[f"{__name__}.DatabaseBackend"])
