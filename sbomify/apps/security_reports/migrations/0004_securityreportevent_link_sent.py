from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("security_reports", "0003_assignment_saved_filters"),
    ]

    operations = [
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
                    ("link_sent", "Sent the researcher a new link"),
                ],
                max_length=30,
            ),
        ),
    ]
