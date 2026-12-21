import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models

import sbomify.apps.core.utils


class Migration(migrations.Migration):
    dependencies = [
        ("security_reports", "0002_bugbountyprogram_pendingreport"),
        ("teams", "0051_workspace_audit_log_retention"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AddField(
            model_name="securityreport",
            name="assignee",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name="+",
                to=settings.AUTH_USER_MODEL,
            ),
        ),
        migrations.AlterField(
            model_name="securityreportevent",
            name="kind",
            field=models.CharField(
                choices=[
                    ("submitted", "Submitted"),
                    ("status_changed", "Status changed"),
                    ("closure_proposed", "Closure proposed"),
                    ("closure_rejected", "Closure rejected"),
                    ("severity_suggested", "Severity suggested"),
                    ("severity_set", "Severity set"),
                    ("assigned", "Assigned"),
                ],
                max_length=30,
            ),
        ),
        migrations.CreateModel(
            name="SavedReportFilter",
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
                ("name", models.CharField(max_length=60)),
                ("query", models.CharField(blank=True, default="", max_length=500)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "team",
                    models.ForeignKey(
                        db_column="workspace_id",
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="security_report_filters",
                        to="teams.workspace",
                    ),
                ),
                (
                    "user",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="+",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "db_table": "security_report_filters",
                "ordering": ["name"],
                "constraints": [
                    models.UniqueConstraint(
                        fields=("team", "user", "name"), name="security_report_filter_name_is_unique"
                    )
                ],
            },
        ),
    ]
