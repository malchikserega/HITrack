import json

from django.db import migrations


RESCAN_TASK_NAME = 'HITrack: Weekly Grype rescan of current images'
RESCAN_REGISTERED_TASK = 'Rescan Current Images'
SYNC_TASK_NAME = 'HITrack: Daily JFrog repository sync (tracked repository keys)'
SYNC_REGISTERED_TASK = 'Sync JFrog Repositories'


def schedule_tasks(apps, schema_editor):
    CrontabSchedule = apps.get_model('django_celery_beat', 'CrontabSchedule')
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')

    weekly, _ = CrontabSchedule.objects.get_or_create(
        minute='0',
        hour='3',
        day_of_week='0',
        day_of_month='*',
        month_of_year='*',
        timezone='UTC',
    )
    PeriodicTask.objects.get_or_create(
        name=RESCAN_TASK_NAME,
        defaults={
            'task': RESCAN_REGISTERED_TASK,
            'crontab': weekly,
            'kwargs': json.dumps({}),
            'enabled': True,
            'description': (
                'Re-runs Grype from the stored SBOM for the images on the tags the '
                'periodic repository scan currently selects, so long-lived charts and '
                'the third-party images they ship are matched against the current '
                'vulnerability database. No image pulls.'
            ),
        },
    )

    daily, _ = CrontabSchedule.objects.get_or_create(
        minute='30',
        hour='2',
        day_of_week='*',
        day_of_month='*',
        month_of_year='*',
        timezone='UTC',
    )
    PeriodicTask.objects.get_or_create(
        name=SYNC_TASK_NAME,
        defaults={
            'task': SYNC_REGISTERED_TASK,
            'crontab': daily,
            'kwargs': json.dumps({
                'only_tracked_keys': True,
                'activate_new': True,
                # New Helm charts are scanned automatically (whole-repository
                # import). New docker entries, e.g. images cached by a Docker
                # Hub remote, are created inactive for manual review.
                'activate_new_package_types': ['helm'],
            }),
            'enabled': True,
            'description': (
                'Discovers new projects inside the Artifactory repository keys HITrack '
                'already tracks. New Helm charts are activated, keeping whole-repository '
                'imports complete; new docker entries are added inactive for review. '
                'Never walks other repository keys on the instance.'
            ),
        },
    )


def unschedule_tasks(apps, schema_editor):
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    PeriodicTask.objects.filter(name=RESCAN_TASK_NAME, task=RESCAN_REGISTERED_TASK).delete()
    PeriodicTask.objects.filter(name=SYNC_TASK_NAME, task=SYNC_REGISTERED_TASK).delete()


class Migration(migrations.Migration):
    dependencies = [
        ('core', '0032_scanrun_waiting_images'),
        ('django_celery_beat', '0019_alter_periodictasks_options'),
    ]

    operations = [
        migrations.RunPython(schedule_tasks, unschedule_tasks),
    ]
