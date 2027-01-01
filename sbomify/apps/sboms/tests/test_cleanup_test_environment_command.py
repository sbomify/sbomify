"""cleanup_test_sbom_environment removes test data of one workspace, and nothing that people made."""

from io import StringIO

import pytest
from django.core.management import call_command

from sbomify.apps.sboms.models import Component, Product
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db


@pytest.fixture
def workspaces():
    """Two workspaces with test data and real data in each."""
    given, other = (Workspace.objects.create(name=name) for name in ("Given", "Other"))
    for team in (given, other):
        for name in ("test-component-1", "test-component-2", "contest-component-1", "backend"):
            Component.objects.create(team=team, name=name)
        for name in ("test-product", "Latest-product"):
            Product.objects.create(team=team, name=name)
    return given, other


def _names(team: Workspace) -> tuple[set[str], set[str]]:
    return tuple(set(model.objects.filter(team=team).values_list("name", flat=True)) for model in (Component, Product))


def _run(*arguments: str) -> str:
    out = StringIO()
    call_command("cleanup_test_sbom_environment", *arguments, stdout=out)
    return out.getvalue()


def test_it_deletes_the_test_data_of_the_workspace_and_keeps_the_rest(workspaces):
    given, other = workspaces
    untouched = _names(other)

    output = _run("--team-id", str(given.id))

    assert _names(given) == ({"contest-component-1", "backend"}, {"Latest-product"})
    assert _names(other) == untouched
    assert "Cleanup completed for workspace: Given" in output


def test_a_dry_run_counts_and_deletes_nothing(workspaces):
    given, _ = workspaces
    before = _names(given)

    output = _run("--team-id", str(given.id), "--dry-run")

    assert "2 test components" in output
    assert "1 test products" in output
    assert "Deleted" not in output
    assert _names(given) == before


def test_an_unknown_workspace_is_an_error_and_deletes_nothing(workspaces):
    before = Component.objects.count(), Product.objects.count()

    with pytest.raises(Workspace.DoesNotExist):
        _run("--team-id", "999999")

    assert (Component.objects.count(), Product.objects.count()) == before
