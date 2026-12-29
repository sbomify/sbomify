from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("sboms", "0072_component_type_tea_subscription"),
    ]

    operations = [
        migrations.RemoveField(
            model_name="component",
            name="sbom_freshness_days",
        ),
    ]
