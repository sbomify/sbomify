import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("security_advisories", "0015_advisoryproduct_gated_access_snapshot"),
        ("teams", "0048_rename_team_workspace"),
    ]

    operations = [
        migrations.CreateModel(
            name="DeletedTrackingId",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("tracking_id", models.CharField(max_length=50)),
                ("deleted_at", models.DateTimeField(auto_now_add=True)),
                (
                    "team",
                    models.ForeignKey(
                        db_constraint=False,
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="+",
                        to="teams.workspace",
                    ),
                ),
            ],
            options={
                "db_table": "security_advisories_deleted_tracking_ids",
                "constraints": [
                    models.UniqueConstraint(
                        fields=("team", "tracking_id"), name="security_advisory_unique_deleted_id_per_team"
                    )
                ],
            },
        ),
    ]
