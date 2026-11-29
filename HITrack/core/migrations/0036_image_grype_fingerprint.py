from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0035_schedule_threat_intel_rematch'),
    ]

    operations = [
        migrations.AddField(
            model_name='image',
            name='grype_fingerprint',
            field=models.CharField(blank=True, max_length=64, null=True),
        ),
    ]
