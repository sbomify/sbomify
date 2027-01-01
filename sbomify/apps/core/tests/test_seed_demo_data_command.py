"""seed_demo_data writes public demo content, so it has to be asked for outside development."""

import pytest
from django.core.management import CommandError, call_command

from sbomify.apps.core.management.commands.seed_demo_data import Command
from sbomify.apps.teams.models import Workspace


@pytest.fixture
def seeded(db, monkeypatch) -> list[str]:
    """The keys of the workspaces a run would have written to."""
    keys: list[str] = []
    monkeypatch.setattr(Command, "_seed_workspace", lambda self, team, catalogue, totals: keys.append(team.key))
    Workspace.objects.all().delete()
    for name in ("Acme", "Globex"):
        Workspace.objects.create(name=name, key=name.lower())
    return keys


@pytest.mark.parametrize("arguments", [[], ["--workspace", "acme"], ["--force"], ["--force", "--workspace", " "]])
def test_outside_development_it_refuses_without_a_workspace_and_force(seeded, settings, arguments):
    settings.DEBUG = False

    with pytest.raises(CommandError):
        call_command("seed_demo_data", *arguments)

    assert seeded == []


def test_outside_development_it_seeds_only_the_workspace_it_was_given(seeded, settings):
    settings.DEBUG = False

    call_command("seed_demo_data", "--force", "--workspace", "acme")

    assert seeded == ["acme"]


def test_in_development_it_still_seeds_every_workspace(seeded, settings):
    settings.DEBUG = True

    call_command("seed_demo_data")

    assert seeded == ["acme", "globex"]
