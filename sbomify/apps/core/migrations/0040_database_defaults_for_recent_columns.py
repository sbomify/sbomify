"""Give the NOT NULL columns of the last releases a database default.

``AddField`` with only a Django-side ``default`` fills the rows there are and
then drops the default again, so from then on every INSERT has to name the
column. A rolling deploy migrates first and replaces the pods afterwards, and a
rollback of the code leaves the schema where it is. Both times code of an
earlier release inserts without the column, and the insert fails.

These are the columns releases after v26.11.0 do not know from it. Code older
than that is no longer rolled out from or back to. Each default is the one
Django sends. New columns take ``db_default`` in their own migration, which
``core/tests/test_rolling_deploy_columns.py`` holds them to.

A default changes the catalog only, no row, but the ALTER locks its table. So
each table is altered once and in a transaction of its own, and gives up after
five seconds rather than queue the site's reads behind a long transaction. It
can be run again: a table already altered is altered to the same.
"""

from django.db import migrations


def _give_defaults(table, **defaults):
    def alter(action):
        def run(apps, schema_editor):
            schema_editor.execute("SET LOCAL lock_timeout = '5s'")
            schema_editor.execute(
                f"ALTER TABLE {table} "
                + ", ".join(f"ALTER COLUMN {column} {action.format(value)}" for column, value in defaults.items())
            )

        return run

    return migrations.RunPython(alter("SET DEFAULT {}"), alter("DROP DEFAULT"), atomic=True)


class Migration(migrations.Migration):
    atomic = False

    dependencies = [
        ("core", "0039_release_archived_reason"),
        ("controls", "0010_controlmapping_source"),
        ("integrations", "0003_workspace_client_credentials"),
        ("sboms", "0070_custom_metadata"),
        ("security_advisories", "0013_status_applies_to"),
        ("teams", "0051_workspace_audit_log_retention"),
        ("vulnerability_scanning", "0018_dt_tracked_scope"),
    ]

    operations = [
        _give_defaults("controls_mapping", source="'manual'"),
        _give_defaults("core_releases", archived_reason="''", withdrawn_reason="''"),
        _give_defaults(
            "integrations_integration",
            account="'{}'",
            client_id="''",
            client_secret="''",  # nosec B106 - the empty value, not a secret
        ),
        _give_defaults("sboms_components", custom_metadata="'{}'", vcs_url="''"),
        _give_defaults("sboms_products", custom_metadata="'{}'"),
        _give_defaults("security_advisories_product_statuses", applies_to="''"),
        _give_defaults("vulnerability_scanning_sbom_dt_project_versions", dt_is_latest="false"),
        _give_defaults("workspaces_workspaces", audit_log_retention_days="365"),
    ]
