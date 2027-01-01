from django.db import migrations


def delete_sign_in_tokens(apps, schema_editor):
    """Nothing reads the tokens of the identity provider, and sign-in no longer saves them."""
    apps.get_model("socialaccount", "SocialToken").objects.all().delete()


class Migration(migrations.Migration):
    dependencies = [
        ("access_tokens", "0012_store_token_hash"),
        ("socialaccount", "0006_alter_socialaccount_extra_data"),
    ]

    operations = [
        migrations.RunPython(delete_sign_in_tokens, migrations.RunPython.noop),
    ]
