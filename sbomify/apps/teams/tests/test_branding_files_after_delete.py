"""Deleting a workspace removes the branding images it uploaded, and no others."""

from __future__ import annotations

from typing import Any

import pytest

from sbomify.apps.core.tests.s3_fixtures import MemoryObjectStore, queued_file_deletes, run_file_deletes
from sbomify.apps.teams.models import Workspace
from sbomify.apps.teams.utils import delete_workspace_with_billing_cleanup


@pytest.mark.django_db
def test_a_deleted_workspace_takes_its_own_branding_images_along(
    object_store: MemoryObjectStore, django_capture_on_commit_callbacks: Any
) -> None:
    other = "team_someone-else_logo_1.png"
    team = Workspace.objects.create(name="Branded", key="branded")
    team.branding_info = {"icon": "team_branded_icon_1.png", "logo": other, "brand_color": "#123456"}
    team.save()
    object_store.objects = {"team_branded_icon_1.png": b"icon", other: b"logo"}

    with django_capture_on_commit_callbacks(execute=True):
        delete_workspace_with_billing_cleanup(team)
    run_file_deletes()

    assert set(object_store.objects) == {other}


@pytest.mark.django_db
@pytest.mark.parametrize("branding", [{}, {"icon": "", "logo": None}])
def test_a_workspace_without_images_queues_nothing(
    django_capture_on_commit_callbacks: Any, branding: dict[str, Any]
) -> None:
    team = Workspace.objects.create(name="Plain", key="plain", branding_info=branding)

    with django_capture_on_commit_callbacks(execute=True):
        delete_workspace_with_billing_cleanup(team)

    assert not Workspace.objects.filter(key="plain").exists()
    assert not queued_file_deletes()
