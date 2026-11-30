import json

from django.db import migrations


TASK_NAME = 'HITrack: Daily pruning of superseded scan artifacts'
REGISTERED_TASK = 'Prune Scan Artifacts'


def schedule_scan_artifact_pruning(apps, schema_editor):
    CrontabSchedule = apps.get_model('django_celery_beat', 'CrontabSchedule')
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')

    # Every rescan whose report differs adds a stored file, so without pruning
    # storage grows with each weekly rescan. 06:15 UTC follows the nightly
    # rescans, re-match and snapshots, so their results are settled first.
    schedule, _ = CrontabSchedule.objects.get_or_create(
        minute='15',
        hour='6',
        day_of_week='*',
        day_of_month='*',
        month_of_year='*',
        timezone='UTC',
    )
    PeriodicTask.objects.get_or_create(
        name=TASK_NAME,
        defaults={
            'task': REGISTERED_TASK,
            'crontab': schedule,
            'kwargs': json.dumps({}),
            'enabled': True,
            'description': (
                'Deletes stored SBOM/Grype reports beyond the newest '
                'SCAN_ARTIFACT_RETENTION per image and kind. The report behind '
                "an image's current results is always kept."
            ),
        },
    )


def remove_scan_artifact_pruning(apps, schema_editor):
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    PeriodicTask.objects.filter(name=TASK_NAME, task=REGISTERED_TASK).delete()


class Migration(migrations.Migration):
    dependencies = [
        ('core', '0039_drop_image_report_json'),
        ('django_celery_beat', '0019_alter_periodictasks_options'),
    ]

    operations = [
        migrations.RunPython(
            schedule_scan_artifact_pruning,
            remove_scan_artifact_pruning,
        ),
    ]
