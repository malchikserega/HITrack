from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.db import connection
from django.db.migrations.executor import MigrationExecutor

from .export_image_reports_to_artifacts import legacy_columns


class Command(BaseCommand):
    help = 'Export and verify legacy scan reports, then apply pending migrations. Stop writers before running.'

    def handle(self, *args, **options):
        executor = MigrationExecutor(connection)
        add_storage = ('core', '0038_image_report_artifacts')
        if add_storage not in executor.loader.applied_migrations:
            call_command('migrate', *add_storage, interactive=False, stdout=self.stdout, stderr=self.stderr)

        if legacy_columns():
            self.stdout.write('Exporting legacy reports. Rerun this command to resume an interrupted upgrade.')
            call_command('export_image_reports_to_artifacts', stdout=self.stdout, stderr=self.stderr)
            call_command('export_image_reports_to_artifacts', verify=True, stdout=self.stdout, stderr=self.stderr)

        call_command('migrate', interactive=False, stdout=self.stdout, stderr=self.stderr)
