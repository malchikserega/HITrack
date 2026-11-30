import json

from django.db import migrations


TASK_NAME = 'HITrack: Daily threat-intel re-match'
REGISTERED_TASK = 'Rematch Images For Threat Intel'


def schedule(apps, schema_editor):
    CrontabSchedule = apps.get_model('django_celery_beat', 'CrontabSchedule')
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    daily, _ = CrontabSchedule.objects.get_or_create(
        minute='45',
        hour='2',
        day_of_week='*',
        day_of_month='*',
        month_of_year='*',
        timezone='UTC',
    )
    PeriodicTask.objects.get_or_create(
        name=TASK_NAME,
        defaults={
            'task': REGISTERED_TASK,
            'crontab': daily,
            'kwargs': json.dumps({}),
            'enabled': True,
            'description': (
                "Re-runs Grype from the stored SBOM on current images that contain a "
                "package named by this week's unconfirmed KEV entries or supply-chain "
                "advisories, when their findings predate the advisory. Keeps the weekly "
                "threat-intel view from under-reporting between full rescans."
            ),
        },
    )


def unschedule(apps, schema_editor):
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    PeriodicTask.objects.filter(name=TASK_NAME, task=REGISTERED_TASK).delete()


class Migration(migrations.Migration):
    dependencies = [
        ('core', '0034_vulnerability_alias_and_grype_db_built'),
        ('django_celery_beat', '0019_alter_periodictasks_options'),
    ]

    operations = [
        migrations.RunPython(schedule, unschedule),
    ]
