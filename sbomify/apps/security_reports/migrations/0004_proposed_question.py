from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("security_reports", "0003_assignment_saved_filters"),
    ]

    operations = [
        migrations.AddField(
            model_name="securityreport",
            name="proposed_question",
            field=models.TextField(blank=True, default=""),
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
                ],
                max_length=30,
            ),
        ),
    ]
