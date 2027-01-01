from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("security_advisories", "0014_advisoryevent_occurred_at"),
    ]

    operations = [
        migrations.AddField(
            model_name="advisoryproduct",
            name="gated_access_snapshot",
            field=models.BooleanField(
                editable=False,
                help_text="Readers with gated access could see the product when it was deleted.",
                null=True,
            ),
        ),
    ]
