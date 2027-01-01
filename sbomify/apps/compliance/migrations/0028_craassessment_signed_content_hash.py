"""Record which text a declaration was signed for.

A database default, so a pod that still runs the previous release inserts an
assessment without naming the column.
"""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("compliance", "0027_alter_craassessment_is_eu_established"),
    ]

    operations = [
        migrations.AddField(
            model_name="craassessment",
            name="signed_content_hash",
            field=models.CharField(
                blank=True,
                db_default="",
                default="",
                help_text="SHA-256 of the declaration this signature was given for, with its signature block empty.",
                max_length=64,
            ),
        ),
    ]
