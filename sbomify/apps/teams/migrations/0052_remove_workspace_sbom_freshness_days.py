from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("teams", "0051_workspace_audit_log_retention"),
    ]

    operations = [
        migrations.RemoveField(
            model_name="workspace",
            name="sbom_freshness_days",
        ),
    ]
