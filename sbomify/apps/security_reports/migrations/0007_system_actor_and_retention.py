from django.db import migrations, models

ACTORS = [("person", "Person"), ("agent", "Agent"), ("researcher", "Researcher"), ("system", "sbomify")]


class Migration(migrations.Migration):
    dependencies = [
        ("security_reports", "0006_credit_and_advisory"),
    ]

    operations = [
        *(
            migrations.AlterField(
                model_name=model_name,
                name="actor_kind",
                field=models.CharField(choices=ACTORS, max_length=20),
            )
            for model_name in ("securityreportevent", "internalnote", "researcherreply")
        ),
        migrations.AddField(
            model_name="bugbountyprogram",
            name="retention_years",
            field=models.PositiveSmallIntegerField(default=10),
        ),
        migrations.AddConstraint(
            model_name="bugbountyprogram",
            constraint=models.CheckConstraint(
                condition=models.Q(("retention_years__gte", 1), ("retention_years__lte", 30)),
                name="bug_bounty_retention_in_bounds",
            ),
        ),
    ]
