import json

from django.db import migrations


TASK_NAME = 'HITrack: Dashboard analytics refresh'
REGISTERED_TASK = 'Refresh Dashboard Analytics'


def schedule_dashboard_analytics_refresh(apps, schema_editor):
    IntervalSchedule = apps.get_model('django_celery_beat', 'IntervalSchedule')
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')

    schedule, _ = IntervalSchedule.objects.get_or_create(every=5, period='minutes')
    PeriodicTask.objects.get_or_create(
        name=TASK_NAME,
        defaults={
            'task': REGISTERED_TASK,
            'interval': schedule,
            'kwargs': json.dumps({}),
            'enabled': True,
            # A run still queued when the next is due is redundant; drop it.
            'expire_seconds': 240,
            'description': (
                'Precomputes the dashboard risk rankings and fixability analytics, '
                'which take tens of seconds to aggregate, so the dashboard serves a '
                'stored copy instead of computing them on each page load.'
            ),
        },
    )


def remove_dashboard_analytics_refresh(apps, schema_editor):
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    PeriodicTask.objects.filter(name=TASK_NAME, task=REGISTERED_TASK).delete()


class Migration(migrations.Migration):
    dependencies = [
        ('core', '0040_schedule_scan_artifact_pruning'),
        ('django_celery_beat', '0019_alter_periodictasks_options'),
    ]

    operations = [
        migrations.RunPython(
            schedule_dashboard_analytics_refresh,
            remove_dashboard_analytics_refresh,
        ),
    ]
