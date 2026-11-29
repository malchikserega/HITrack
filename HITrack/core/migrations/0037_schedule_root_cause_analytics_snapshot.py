import json

from django.db import migrations


TASK_NAME = 'HITrack: Daily root-cause analytics snapshot'
REGISTERED_TASK = 'Collect Root Cause Analytics Snapshot'


def schedule_root_cause_analytics_snapshot(apps, schema_editor):
    CrontabSchedule = apps.get_model('django_celery_beat', 'CrontabSchedule')
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')

    # The Shared Root Causes and Base Images & Distros pages read only the
    # latest snapshot, so without a schedule they freeze at the last manual
    # run. 05:30 UTC follows the nightly threat-intel re-match and enrichment
    # retry so the snapshots reflect their results.
    schedule, _ = CrontabSchedule.objects.get_or_create(
        minute='30',
        hour='5',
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
            'kwargs': json.dumps({'retention_days': 30}),
            'enabled': True,
            'description': (
                'Daily rebuild of the shared root-cause and base-lineage '
                'analytics snapshots, with cleanup of snapshots older than '
                'the retention window.'
            ),
        },
    )


def remove_root_cause_analytics_snapshot(apps, schema_editor):
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    PeriodicTask.objects.filter(name=TASK_NAME, task=REGISTERED_TASK).delete()


class Migration(migrations.Migration):
    dependencies = [
        ('core', '0036_image_grype_fingerprint'),
        ('django_celery_beat', '0019_alter_periodictasks_options'),
    ]

    operations = [
        migrations.RunPython(
            schedule_root_cause_analytics_snapshot,
            remove_root_cause_analytics_snapshot,
        ),
    ]
