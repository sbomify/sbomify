"""The commands that make and remove test data act on the one workspace they are given."""

import pytest
from django.core.management import CommandError, call_command

from sbomify.apps.sboms.models import Component
from sbomify.apps.teams.models import Workspace


@pytest.mark.django_db
def test_test_data_commands_need_a_workspace_and_touch_no_other() -> None:
    given, other = (Workspace.objects.create(name=name) for name in ("given", "other"))
    for workspace in (given, other):
        Component.objects.create(name="test-component-a", team=workspace)

    for command in ("cleanup_test_sbom_environment", "create_test_sbom_environment"):
        with pytest.raises(CommandError, match="required"):
            call_command(command)
    assert Component.objects.count() == 2

    call_command("cleanup_test_sbom_environment", team_id=given.id)

    assert [component.team for component in Component.objects.all()] == [other]
