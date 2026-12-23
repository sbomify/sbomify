import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("security_advisories", "0013_status_applies_to"),
        ("security_reports", "0005_securityreportevent_link_sent"),
    ]

    operations = [
        migrations.AddField(
            model_name="pendingreport",
            name="credit_name",
            field=models.CharField(blank=True, default="", max_length=100),
        ),
        migrations.AddField(
            model_name="securityreport",
            name="credit_name",
            field=models.CharField(blank=True, default="", max_length=100),
        ),
        migrations.AddField(
            model_name="securityreport",
            name="advisory",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name="security_reports",
                to="security_advisories.securityadvisory",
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
                    ("question_proposed", "Question drafted"),
                    ("question_sent", "Question sent"),
                    ("question_discarded", "Question discarded"),
                    ("link_sent", "Sent the researcher a new link"),
                    ("advisory_created", "Created a draft advisory"),
                ],
                max_length=30,
            ),
        ),
    ]
