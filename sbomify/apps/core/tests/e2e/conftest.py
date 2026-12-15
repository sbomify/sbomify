from pathlib import Path
from typing import Any, Generator
from unittest.mock import patch
from urllib.parse import urlparse

import pytest
from django.conf import settings
from django.contrib.auth.base_user import AbstractBaseUser
from django.test import Client
from django.utils import timezone
from freezegun import freeze_time
from playwright.sync_api import Browser, BrowserContext, Page, Playwright, expect, sync_playwright

from sbomify.apps.core.tests.e2e.utils import (
    BROWSER_HEIGHT,
    BROWSER_WIDTH,
    SNAPSHOT_DIFF_THRESHOLD,
)
from sbomify.apps.core.tests.e2e.utils import (
    assert_screenshot as _assert_screenshot,
)
from sbomify.apps.core.tests.e2e.utils import (
    get_or_create_baseline_screenshot as _get_or_create_baseline_screenshot,
)
from sbomify.apps.core.tests.e2e.utils import (
    take_screenshot as _take_screenshot,
)
from sbomify.apps.core.tests.fixtures import sample_user  # noqa: F401
from sbomify.apps.core.tests.shared_fixtures import (  # noqa: F401
    setup_authenticated_client_session,
    team_with_business_plan,  # noqa: F401
)
from sbomify.apps.plugins.models import RegisteredPlugin

# Playwright's default assertion timeout is 5 s, which is a developer-machine
# number. Several of these tests change a filter and then assert on what the
# round trip produces -- an HTMX fetch, an Alpine re-render, and for the
# dashboard a Chart.js canvas torn down and rebuilt. On a loaded CI runner that
# chain does not reliably finish inside 5 s, and the suite has been losing a
# test or two a run to it: test_dashboard_view_switch_and_trend_filters,
# test_inventory_navigation_and_filters and test_settings_controls_and_navigation
# have all failed this way on master, each passing on the next run.
#
# This buys time, not slack. An assertion still has to come true, and a real
# break still fails -- it just takes longer to say so. Anything genuinely
# needing more than a moment is a UI performance bug and should be fixed there,
# not waited out here.
expect.set_options(timeout=15_000)


@pytest.fixture(scope="session", autouse=True)
def warm_url_resolver() -> None:
    """Build both API surfaces before any test freezes the clock.

    Django imports ROOT_URLCONF lazily, and deriving the v2 schemas under
    freezegun fails: it swaps datetime.datetime for FakeDatetime and pydantic
    dispatches on type identity. Session-scoped, so it runs once, before the
    function-scoped freeze below ever applies. Warming here rather than in
    AppConfig.ready keeps the cost out of workers, management commands and
    every other process that never serves a request (measured at about a
    second and 60 MB per process when it lived there).
    """
    from django.urls import get_resolver

    get_resolver().url_patterns  # noqa: B018


@pytest.fixture(autouse=True)
def freeze_all_time() -> Generator[None, None, None]:
    """Freeze the wall clock, but leave asyncio's clock running.

    Playwright's sync client runs on an asyncio loop in the test thread, and
    some of its timeouts are timers on that loop: wait_for_load_state,
    expect_response, expect_navigation and wait_for_url among them. asyncio
    reads time.monotonic, which freezegun also freezes, so those timers never
    fall due and a wait that should fail after 30 s blocks until the CI job is
    cancelled. real_asyncio gives the loop the real clock back.
    """
    with freeze_time("2020-01-01 00:00:00", real_asyncio=True):
        yield


@pytest.fixture(autouse=True)
def sbomify_app_version() -> Generator[None, None, None]:
    with patch("sbomify.apps.core.context_processors.version") as mock_version:
        mock_version.return_value = "1.0.0"
        yield


@pytest.fixture(scope="session")
def playwright() -> Generator[Playwright, Any, None]:
    with sync_playwright() as playwright_instance:
        yield playwright_instance


@pytest.fixture(scope="session")
def browser(playwright: Playwright) -> Generator[Browser, Any, None]:
    browser_instance = playwright.chromium.connect_over_cdp(settings.PLAYWRIGHT_CDP_ENDPOINT)
    yield browser_instance
    browser_instance.close()


@pytest.fixture
def browser_base_url(live_server) -> str:
    original_hostname = urlparse(live_server.url).hostname
    return live_server.url.replace(original_hostname, getattr(settings, "PLAYWRIGHT_DJANGO_HOST", original_hostname))


def setup_browser_session(
    browser_base_url: str,
    sample_user: AbstractBaseUser,
    team_with_business_plan,
) -> dict[str, Any]:
    # A team with an active business subscription has, by definition, finished
    # plan selection. The shared fixture leaves ``has_selected_billing_plan``
    # at its model default (False), which makes the dashboard (and every other
    # authenticated page) redirect into the onboarding plan-selection wizard.
    if not team_with_business_plan.has_selected_billing_plan:
        team_with_business_plan.has_selected_billing_plan = True
        team_with_business_plan.save(update_fields=["has_selected_billing_plan"])

    # The registry is written in real time at database setup, years after the
    # frozen clock, so every plugin would otherwise be marked new on the page.
    RegisteredPlugin.objects.update(created_at=timezone.now())

    django_client = Client()
    setup_authenticated_client_session(django_client, team_with_business_plan, sample_user)

    session = django_client.session
    session["current_workspace"]["has_completed_wizard"] = True
    session.save()

    return {
        "name": "sessionid",
        "value": session.session_key,
        "domain": urlparse(browser_base_url).hostname,
        "path": "/",
        "httpOnly": True,
        "secure": False,
        "sameSite": "Lax",
    }


@pytest.fixture
def browser_context(
    browser: Browser,
    browser_base_url: str,
    sample_user: AbstractBaseUser,
    team_with_business_plan,
) -> Generator[BrowserContext, Any, None]:
    context = browser.new_context(
        base_url=browser_base_url,
        viewport={"width": BROWSER_WIDTH, "height": BROWSER_HEIGHT},
        device_scale_factor=1,
        reduced_motion="reduce",
    )

    session_cookie = setup_browser_session(browser_base_url, sample_user, team_with_business_plan)
    context.add_cookies([session_cookie])

    yield context

    context.close()


@pytest.fixture
def authenticated_page(
    browser_context: BrowserContext,
) -> Generator[Page, Any, None]:
    page_instance = browser_context.new_page()
    yield page_instance
    page_instance.close()


class SnapshotMixin:
    def __init__(self, test_name: str) -> None:
        self.test_name = test_name

    def assert_screenshot(
        self,
        baseline_image_path: str | Path,
        current_image_path: str | Path,
        threshold: float = SNAPSHOT_DIFF_THRESHOLD,
    ) -> None:
        _assert_screenshot(baseline_image_path, current_image_path, threshold)

    def get_or_create_baseline_screenshot(self, page: Page, width: int) -> Path:
        return _get_or_create_baseline_screenshot(page, self.test_name, width)

    def take_screenshot(self, page: Page, width: int) -> Path:
        return _take_screenshot(page, self.test_name, width)


@pytest.fixture
def snapshot(request: pytest.FixtureRequest) -> SnapshotMixin:
    return SnapshotMixin(request.node.name)
