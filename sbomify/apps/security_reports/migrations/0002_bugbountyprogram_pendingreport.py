import django.db.models.deletion
from django.db import migrations, models

import sbomify.apps.core.utils


class Migration(migrations.Migration):
    dependencies = [
        ("security_reports", "0001_initial"),
        ("teams", "0051_workspace_audit_log_retention"),
    ]

    operations = [
        migrations.CreateModel(
            name="BugBountyProgram",
            fields=[
                (
                    "team",
                    models.OneToOneField(
                        db_column="workspace_id",
                        on_delete=django.db.models.deletion.CASCADE,
                        primary_key=True,
                        related_name="bug_bounty_program",
                        serialize=False,
                        to="teams.workspace",
                    ),
                ),
                ("enabled", models.BooleanField(default=False)),
                ("daily_cap", models.PositiveSmallIntegerField(default=50)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "db_table": "security_report_programs",
            },
        ),
        migrations.CreateModel(
            name="PendingReport",
            fields=[
                (
                    "id",
                    models.CharField(
                        default=sbomify.apps.core.utils.generate_id,
                        editable=False,
                        max_length=20,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("email", models.EmailField(max_length=254)),
                ("title", models.CharField(max_length=200)),
                ("details", models.TextField()),
                ("token_hash", models.CharField(editable=False, max_length=64, unique=True)),
                ("expires_at", models.DateTimeField()),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "team",
                    models.ForeignKey(
                        db_column="workspace_id",
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="pending_security_reports",
                        to="teams.workspace",
                    ),
                ),
            ],
            options={
                "db_table": "security_report_pending",
                "indexes": [models.Index(fields=["team", "created_at"], name="security_report_pending_idx")],
            },
        ),
    ]
