"""Tests for context processors."""

import os
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from django.db import connection
from django.http import HttpRequest
from django.test import RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import ResolverMatch

from sbomify.apps.core.context_processors import (
    app_context,
    pending_invitations_context,
    posthog_context,
    sentry_context,
    version_context,
)
from sbomify.apps.core.models import User
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.teams.models import Member, Workspace


def _context_request(member: Member) -> HttpRequest:
    request = RequestFactory().get("/products/")
    request.user = member.user
    request.session = {"current_workspace": {"key": member.team.key, "role": "owner"}}
    return request


@pytest.mark.django_db
def test_nested_renders_reuse_request_context(
    sample_team_with_owner_member: Member, django_assert_num_queries: Any
) -> None:
    request = _context_request(sample_team_with_owner_member)
    with patch("sbomify.apps.core.context_processors.version", return_value="1.2.3") as version:
        first = app_context(request)
        with django_assert_num_queries(0):
            for _ in range(10):
                repeated = app_context(request)
                assert repeated == first
                assert repeated is not first
        version.assert_called_once()
    assert first["can_administer"]


@pytest.mark.django_db
def test_new_request_reads_role_changes(sample_team_with_owner_member: Member) -> None:
    member = sample_team_with_owner_member
    assert app_context(_context_request(member))["can_administer"]
    member.role = "member"
    member.save(update_fields=["role"])
    context = app_context(_context_request(member))
    assert context["can_manage"]
    assert not context["can_administer"]
    assert not context["is_owner"]


@pytest.mark.django_db
@pytest.mark.parametrize("scope", ["session", "url"])
def test_request_context_follows_workspace_changes(sample_team_with_owner_member: Member, scope: str) -> None:
    member = sample_team_with_owner_member
    workspace = Workspace.objects.create(name="Other workspace")
    Member.objects.create(team=workspace, user=member.user, role="member")
    request = _context_request(member)
    assert app_context(request)["can_administer"]
    if scope == "session":
        request.session["current_workspace"]["key"] = workspace.key
    else:
        request.resolver_match = ResolverMatch(lambda request: None, (), {"workspace_key": workspace.key})
    context = app_context(request)
    assert context["team"] == workspace
    assert context["can_manage"]
    assert not context["can_administer"]


@pytest.mark.django_db
def test_request_context_follows_user_changes(sample_team_with_owner_member: Member, guest_user: User) -> None:
    request = _context_request(sample_team_with_owner_member)
    assert app_context(request)["can_manage"]
    request.user = guest_user
    context = app_context(request)
    assert not context["can_manage"]
    assert not context["can_administer"]


@pytest.mark.django_db
def test_access_request_count_reuses_the_workspace_and_role(
    sample_team_with_owner_member: Member, guest_user: User
) -> None:
    member = sample_team_with_owner_member
    AccessRequest.objects.create(team=member.team, user=guest_user)

    with CaptureQueriesContext(connection) as queries:
        context = app_context(_context_request(member))

    assert context["pending_access_requests_count"] == 1
    for model in (Workspace, Member):
        reads = [query for query in queries if f'FROM "{model._meta.db_table}"' in query["sql"]]
        assert len(reads) == 1, model.__name__

    member.role = "member"
    member.save(update_fields=["role"])
    assert app_context(_context_request(member))["pending_access_requests_count"] == 0


class TestVersionContext:
    """Tests for the version_context context processor."""

    def test_returns_app_version_from_package_metadata(self) -> None:
        """Test that app_version is returned from package metadata."""
        request = MagicMock()

        with patch("sbomify.apps.core.context_processors.version") as mock_version:
            mock_version.return_value = "1.2.3"
            result = version_context(request)

        assert result["app_version"] == "1.2.3"

    def test_returns_none_when_package_not_found(self) -> None:
        """Test that app_version is None when package is not installed."""
        from importlib.metadata import PackageNotFoundError

        request = MagicMock()

        with patch("sbomify.apps.core.context_processors.version") as mock_version:
            mock_version.side_effect = PackageNotFoundError()
            result = version_context(request)

        assert result["app_version"] is None

    def test_returns_git_commit_from_environment(self) -> None:
        """Test that git commit info is returned from environment variables."""
        request = MagicMock()

        env_vars = {
            "SBOMIFY_GIT_COMMIT_SHORT": "abc1234",
            "SBOMIFY_GIT_COMMIT": "abc1234567890abcdef",
            "SBOMIFY_GIT_REF": "v1.2.3",
            "SBOMIFY_BUILD_TYPE": "release",
            "SBOMIFY_BUILD_DATE": "2024-01-15T10:30:00Z",
        }

        with (
            patch("sbomify.apps.core.context_processors.version") as mock_version,
            patch.dict(os.environ, env_vars, clear=False),
        ):
            mock_version.return_value = "1.2.3"
            result = version_context(request)

        assert result["git_commit"] == "abc1234"
        assert result["git_commit_full"] == "abc1234567890abcdef"
        assert result["git_ref"] == "v1.2.3"
        assert result["build_type"] == "release"
        assert result["build_date"] == "2024-01-15T10:30:00Z"

    def test_returns_none_for_missing_environment_variables(self) -> None:
        """Test that None is returned for missing environment variables."""
        request = MagicMock()

        # Clear any existing SBOMIFY_ environment variables
        env_to_clear = {
            "SBOMIFY_GIT_COMMIT_SHORT": "",
            "SBOMIFY_GIT_COMMIT": "",
            "SBOMIFY_GIT_REF": "",
            "SBOMIFY_BUILD_TYPE": "",
            "SBOMIFY_BUILD_DATE": "",
        }

        with (
            patch("sbomify.apps.core.context_processors.version") as mock_version,
            patch.dict(os.environ, env_to_clear, clear=False),
        ):
            mock_version.return_value = "1.2.3"
            result = version_context(request)

        assert result["git_commit"] is None
        assert result["git_commit_full"] is None
        assert result["git_ref"] is None
        assert result["build_type"] is None
        assert result["build_date"] is None

    def test_branch_build_environment_variables(self) -> None:
        """Test that branch build info is correctly returned."""
        request = MagicMock()

        env_vars = {
            "SBOMIFY_GIT_COMMIT_SHORT": "def5678",
            "SBOMIFY_GIT_COMMIT": "def5678901234567890",
            "SBOMIFY_GIT_REF": "master",
            "SBOMIFY_BUILD_TYPE": "branch",
            "SBOMIFY_BUILD_DATE": "2024-01-15T10:30:00Z",
        }

        with (
            patch("sbomify.apps.core.context_processors.version") as mock_version,
            patch.dict(os.environ, env_vars, clear=False),
        ):
            mock_version.return_value = "1.2.3"
            result = version_context(request)

        assert result["git_commit"] == "def5678"
        assert result["git_ref"] == "master"
        assert result["build_type"] == "branch"


@pytest.mark.django_db
class TestPendingInvitationsContext:
    """Tests for the pending_invitations_context context processor."""

    def test_returns_empty_dict_for_unauthenticated_user(self) -> None:
        """Test that empty dict is returned for unauthenticated users."""
        request = MagicMock()
        request.user.is_authenticated = False

        result = pending_invitations_context(request)

        assert result == {}

    def test_returns_count_for_authenticated_user_with_no_invitations(
        self,
    ) -> None:
        """Test that zero count is returned when user has no invitations."""
        request = MagicMock()
        request.user.is_authenticated = True
        request.user.email = "test@example.com"

        result = pending_invitations_context(request)

        assert result["pending_invitations_count"] == 0
        assert result["has_pending_invitations"] is False


class TestPosthogContext:
    """Tests for the posthog_context context processor."""

    @override_settings(POSTHOG_API_KEY="phc_test123", POSTHOG_HOST="https://us.i.posthog.com")
    def test_returns_api_key_from_settings(self) -> None:
        request = MagicMock()
        request.user.is_authenticated = False
        result = posthog_context(request)
        assert result["posthog_api_key"] == "phc_test123"
        assert result["posthog_host"] == "https://us.i.posthog.com"

    @override_settings(POSTHOG_API_KEY="")
    def test_returns_empty_when_api_key_not_set(self) -> None:
        request = MagicMock()
        request.user.is_authenticated = False
        result = posthog_context(request)
        assert result["posthog_api_key"] == ""
        assert result["posthog_identify"] is None

    @override_settings(POSTHOG_API_KEY="phc_test", POSTHOG_HOST="https://eu.i.posthog.com")
    def test_returns_custom_host(self) -> None:
        request = MagicMock()
        request.user.is_authenticated = False
        result = posthog_context(request)
        assert result["posthog_host"] == "https://eu.i.posthog.com"

    @override_settings(POSTHOG_API_KEY="phc_test", POSTHOG_UI_HOST="https://eu.posthog.com/")
    def test_returns_ui_host(self) -> None:
        request = MagicMock()
        request.user.is_authenticated = False
        result = posthog_context(request)
        assert result["posthog_ui_host"] == "https://eu.posthog.com"

    @pytest.mark.parametrize(
        ("api_host", "ui_host"),
        [
            ("https://t.sbomify.com", "https://us.posthog.com"),
            ("https://us.i.posthog.com", "https://us.posthog.com"),
            ("https://eu.i.posthog.com", "https://eu.posthog.com"),
            ("https://posthog.example.com", ""),
            ("", "https://us.posthog.com"),
            ("https://T.sbomify.com:443", "https://us.posthog.com"),
            ("https://EU.i.posthog.com:443", "https://eu.posthog.com"),
        ],
    )
    def test_derives_ui_host_from_api_host(self, api_host: str, ui_host: str) -> None:
        request = MagicMock()
        request.user.is_authenticated = False
        with override_settings(POSTHOG_API_KEY="phc_test", POSTHOG_HOST=api_host, POSTHOG_UI_HOST=""):
            result = posthog_context(request)
        assert result["posthog_ui_host"] == ui_host

    @override_settings(POSTHOG_API_KEY="phc_test", POSTHOG_HOST="https://us.i.posthog.com")
    def test_includes_identify_for_authenticated_user(self) -> None:
        request = MagicMock()
        request.user.is_authenticated = True
        request.user.pk = 42
        request.user.email = "test@example.com"
        request.user.get_full_name.return_value = "Test User"
        request.session = {"current_workspace": {"key": "team_abc"}}
        result = posthog_context(request)
        assert result["posthog_identify"] is not None
        assert result["posthog_identify"]["distinct_id"] == "42"
        assert "email_hash" in result["posthog_identify"]
        assert result["posthog_identify"]["email_hash"] != ""
        assert "email" not in result["posthog_identify"]
        assert "name" not in result["posthog_identify"]
        assert result["posthog_identify"]["workspace_key"] == "team_abc"

    @override_settings(POSTHOG_API_KEY="phc_test", POSTHOG_HOST="https://us.i.posthog.com")
    def test_no_identify_for_anonymous_user(self) -> None:
        request = MagicMock()
        request.user.is_authenticated = False
        result = posthog_context(request)
        assert result["posthog_identify"] is None


class TestSentryContext:
    """Tests for the sentry_context context processor."""

    def test_returns_sentry_dsn_from_environment(self) -> None:
        """Test that sentry_dsn_frontend is returned from environment variable."""
        request = MagicMock()
        dsn = "https://abc123@sentry.example.com/1"

        with patch.dict(os.environ, {"SENTRY_DSN_FRONTEND": dsn}, clear=False):
            with patch("sbomify.apps.plugins.utils.get_sbomify_version") as mock_version:
                mock_version.return_value = "1.0.0"
                result = sentry_context(request)

        assert result["sentry_dsn_frontend"] == dsn
        assert result["sbomify_version"] == "1.0.0"

    def test_returns_empty_string_when_dsn_not_set(self) -> None:
        """Test that empty string is returned when SENTRY_DSN_FRONTEND is not set."""
        request = MagicMock()

        with patch.dict(os.environ, {"SENTRY_DSN_FRONTEND": ""}, clear=False):
            with patch("sbomify.apps.plugins.utils.get_sbomify_version") as mock_version:
                mock_version.return_value = "1.0.0"
                result = sentry_context(request)

        assert result["sentry_dsn_frontend"] == ""

    def test_returns_version_from_get_sbomify_version(self) -> None:
        """Test that sbomify_version is returned from get_sbomify_version."""
        request = MagicMock()

        with patch("sbomify.apps.plugins.utils.get_sbomify_version") as mock_version:
            mock_version.return_value = "2.5.0"
            result = sentry_context(request)

        assert result["sbomify_version"] == "2.5.0"
