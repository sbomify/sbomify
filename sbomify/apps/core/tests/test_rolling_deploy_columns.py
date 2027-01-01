"""Code of the previous release goes on inserting after the new release has migrated.

A rolling deploy migrates before it replaces a pod, and rolling the code back
does not roll the schema back. Code that does not know a column leaves it out
of its INSERTs, which a NOT NULL column without a database default refuses.
"""

from __future__ import annotations

import importlib
from collections.abc import Iterator

import pytest
from django.apps import apps as django_apps
from django.db import connection, models
from django.db.migrations.loader import MigrationLoader
from django.db.migrations.state import ProjectState
from django.db.models import NOT_PROVIDED

# The newest migration of each app when this test was written. Columns added
# before it are what they are; every one added since is checked.
# ponytail: a table created after it is not covered. Move it forward to cover those.
BASELINE = [
    ("access_tokens", "0012_store_token_hash"),
    ("audit", "0002_system_actor"),
    ("billing", "0012_billingplan_max_active_releases"),
    ("compliance", "0027_alter_craassessment_is_eu_established"),
    ("controls", "0012_backfill_cra_catalogs"),
    ("core", "0040_database_defaults_for_recent_columns"),
    ("documents", "0017_accessrequestdecision"),
    ("integrations", "0004_integration_sync_queued_at"),
    ("oidc", "0002_remove_oidcbinding_oidc_binding_unique_per_component_repo_ids_and_more"),
    ("onboarding", "0010_onboardingemail_handed_to_mailer_at"),
    ("plugins", "0026_assessmentrun_retry_at"),
    ("sboms", "0073_remove_component_sbom_freshness_days"),
    ("security_advisories", "0014_advisoryevent_occurred_at"),
    ("tea", "0001_initial"),
    ("teams", "0052_remove_workspace_sbom_freshness_days"),
    ("vulnerability_scanning", "0022_product_triage_vex"),
]

migration = importlib.import_module("sbomify.apps.core.migrations.0040_database_defaults_for_recent_columns")


def _columns_old_code_cannot_leave_out(old: ProjectState, new: ProjectState) -> Iterator[str]:
    """The columns ``new`` adds to a table ``old`` has, NOT NULL and without a database default."""
    for key, model in new.models.items():
        if key not in old.models:
            continue
        for name, field in model.fields.items():
            optional = field.null or field.many_to_many or field.generated or field.db_default is not NOT_PROVIDED
            if name not in old.models[key].fields and not optional:
                yield ".".join((*key, name))


@pytest.fixture
def loader(settings) -> MigrationLoader:
    settings.MIGRATION_MODULES = {}  # the suite runs with --nomigrations
    return MigrationLoader(None)


def test_a_column_added_to_an_existing_table_has_a_database_default(loader: MigrationLoader) -> None:
    missing = list(_columns_old_code_cannot_leave_out(loader.project_state(BASELINE), loader.project_state()))

    assert not missing, (
        f"{missing}: pods of the previous release cannot insert once this migration has run. "
        'Give the field db_default as well as default, for example CharField(default="", db_default="").'
    )


@pytest.mark.parametrize(
    ("field", "refused"),
    [
        (models.CharField(max_length=9, default=""), True),
        (models.CharField(max_length=9, default="", db_default=""), False),
        (models.CharField(max_length=9, null=True), False),
    ],
    ids=["django-default-only", "database-default", "nullable"],
)
def test_the_check_tells_the_columns_apart(loader: MigrationLoader, field: models.Field, refused: bool) -> None:
    old = loader.project_state(BASELINE)
    new = old.clone()
    new.add_field("core", "release", "probe", field, preserve_default=True)

    assert list(_columns_old_code_cannot_leave_out(old, new)) == (["core.release.probe"] if refused else [])


@pytest.mark.django_db
def test_the_recent_columns_default_to_what_django_sends() -> None:
    fields = {
        (model._meta.db_table, field.column): field
        for model in django_apps.get_models()
        for field in model._meta.concrete_fields
    }
    query = """
        SELECT table_name, column_name, column_default FROM information_schema.columns
        WHERE table_schema = current_schema() AND column_default IS NOT NULL
    """

    def defaults(cursor) -> dict[tuple[str, str], str]:
        cursor.execute(query)
        return {(table, column): default for table, column, default in cursor.fetchall()}

    with connection.cursor() as cursor, connection.schema_editor() as editor:
        before = defaults(cursor)
        for operation in migration.Migration.operations:
            operation.code(django_apps, editor)
        given = {key: default for key, default in defaults(cursor).items() if key not in before}

        assert len(given) == 12
        for key, default in given.items():
            field = fields[key]
            cursor.execute(f"SELECT {default}")
            (value,) = cursor.fetchone()
            if isinstance(field, models.JSONField):
                value = field.from_db_value(value, None, connection)
            assert value == field.get_default(), key

        for operation in migration.Migration.operations:
            operation.reverse_code(django_apps, editor)
        assert defaults(cursor) == before
