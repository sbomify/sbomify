"""Tests for core cron tasks."""

from datetime import timedelta
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from sbomify.apps.core.cron import purge_expired_sessions

User = get_user_model()


class TestPurgeSoftDeletedUsers:
    """Tests for the purge_soft_deleted_users cron task."""

    @pytest.mark.django_db
    def test_purges_expired_user(self, django_user_model):
        """Users past the grace period are hard-deleted."""
        from sbomify.apps.core.cron import purge_soft_deleted_users
        from sbomify.apps.core.services.account_deletion import SOFT_DELETE_GRACE_DAYS

        user = django_user_model.objects.create_user(
            username="expired_user",
            email="expired@example.com",
            password="test",
            is_active=False,
        )
        user.deleted_at = timezone.now() - timedelta(days=SOFT_DELETE_GRACE_DAYS + 1)
        user.save()
        user_id = user.id

        with patch("sbomify.apps.core.services.account_deletion._delete_keycloak_user", return_value=True):
            purge_soft_deleted_users()

        assert not User.objects.filter(id=user_id).exists()

    @pytest.mark.django_db
    def test_does_not_purge_within_grace_period(self, django_user_model):
        """Users within the grace period are NOT purged."""
        from sbomify.apps.core.cron import purge_soft_deleted_users

        user = django_user_model.objects.create_user(
            username="recent_user",
            email="recent@example.com",
            password="test",
            is_active=False,
        )
        user.deleted_at = timezone.now() - timedelta(days=5)
        user.save()
        user_id = user.id

        purge_soft_deleted_users()

        assert User.objects.filter(id=user_id).exists()

    @pytest.mark.django_db
    def test_does_not_purge_active_users(self, django_user_model):
        """Active users are never purged even if deleted_at is set."""
        from sbomify.apps.core.cron import purge_soft_deleted_users
        from sbomify.apps.core.services.account_deletion import SOFT_DELETE_GRACE_DAYS

        user = django_user_model.objects.create_user(
            username="active_user",
            email="active@example.com",
            password="test",
            is_active=True,
        )
        user.deleted_at = timezone.now() - timedelta(days=SOFT_DELETE_GRACE_DAYS + 10)
        user.save()
        user_id = user.id

        purge_soft_deleted_users()

        assert User.objects.filter(id=user_id).exists()

    @pytest.mark.django_db
    def test_noop_when_no_users_to_purge(self):
        """Task completes cleanly when no users need purging."""
        from sbomify.apps.core.cron import purge_soft_deleted_users

        purge_soft_deleted_users()

    @pytest.mark.django_db
    def test_continues_after_individual_failure(self, django_user_model):
        """Task continues processing remaining users if one fails."""
        from sbomify.apps.core.cron import purge_soft_deleted_users
        from sbomify.apps.core.services.account_deletion import SOFT_DELETE_GRACE_DAYS

        user1 = django_user_model.objects.create_user(
            username="fail_user",
            email="fail@example.com",
            password="test",
            is_active=False,
        )
        user1.deleted_at = timezone.now() - timedelta(days=SOFT_DELETE_GRACE_DAYS + 1)
        user1.save()

        user2 = django_user_model.objects.create_user(
            username="succeed_user",
            email="succeed@example.com",
            password="test",
            is_active=False,
        )
        user2.deleted_at = timezone.now() - timedelta(days=SOFT_DELETE_GRACE_DAYS + 1)
        user2.save()
        user2_id = user2.id

        # Keyed on which user, not on call order. purge_soft_deleted_users
        # iterates an unordered queryset, so Postgres is free to hand back
        # either user first; failing "the first call" made the surviving user
        # a matter of row order, and CI duly ordered it the other way.
        def mock_hard_delete(user):
            if user.username == "fail_user":
                raise Exception("Simulated failure")
            user.delete()
            return True

        with patch("sbomify.apps.core.services.account_deletion.hard_delete_user", side_effect=mock_hard_delete):
            purge_soft_deleted_users()

        assert not User.objects.filter(id=user2_id).exists()


class TestPurgeExpiredSessions:
    """Tests for the purge_expired_sessions cron task."""

    @pytest.fixture
    def sessions(self, db, monkeypatch):
        monkeypatch.setattr("sbomify.apps.core.cron.SESSION_PURGE_BATCH_SIZE", 2)
        now = timezone.now()
        for number in range(5):
            Session.objects.create(
                session_key=f"expired-{number}", session_data="", expire_date=now - timedelta(days=number, minutes=1)
            )
        Session.objects.create(session_key="live", session_data="", expire_date=now + timedelta(minutes=1))

    def test_only_expired_sessions_go_and_in_small_steps(self, sessions):
        with CaptureQueriesContext(connection) as queries:
            purge_expired_sessions()

        assert list(Session.objects.values_list("session_key", flat=True)) == ["live"]
        assert len([q for q in queries if q["sql"].startswith("DELETE")]) == 3

    def test_a_session_renewed_during_the_run_stays(self, sessions):
        def renew(execute, sql, params, many, context):
            if sql.startswith("DELETE"):
                Session.objects.filter(pk="expired-0").update(expire_date=timezone.now() + timedelta(days=1))
            return execute(sql, params, many, context)

        with connection.execute_wrapper(renew):
            purge_expired_sessions()

        assert set(Session.objects.values_list("session_key", flat=True)) == {"expired-0", "live"}
