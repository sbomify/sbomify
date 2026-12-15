from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("controls", "0010_controlmapping_source"),
    ]

    operations = [
        migrations.AlterField(
            model_name="controlcatalog",
            name="source",
            field=models.CharField(
                choices=[
                    ("builtin", "Built-in"),
                    ("custom", "Custom"),
                    ("vanta", "Vanta"),
                    ("cra", "CRA assessment"),
                ],
                default="builtin",
                max_length=20,
            ),
        ),
    ]
