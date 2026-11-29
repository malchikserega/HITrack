import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    """Pointers from an image to the stored reports behind its current results.

    Step (a) of moving the SBOM / Grype JSON out of core_image. After it, run
    ``manage.py export_image_reports_to_artifacts`` (and ``--verify``) before
    0039 drops the JSON columns.
    """

    dependencies = [
        ('core', '0037_schedule_root_cause_analytics_snapshot'),
    ]

    operations = [
        migrations.AddField(
            model_name='image',
            name='sbom_artifact',
            field=models.ForeignKey(
                blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL,
                related_name='+', to='core.scanartifact',
            ),
        ),
        migrations.AddField(
            model_name='image',
            name='grype_artifact',
            field=models.ForeignKey(
                blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL,
                related_name='+', to='core.scanartifact',
            ),
        ),
    ]
