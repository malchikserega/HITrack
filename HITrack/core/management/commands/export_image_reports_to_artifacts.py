"""Move the SBOM / Grype reports still held in ``core_image`` into stored artifacts.

Run between migrations 0038 (adds ``Image.sbom_artifact`` / ``grype_artifact``)
and 0039 (drops ``core_image.sbom_data`` / ``grype_data``); 0039 refuses to run
while an image still has a report in those columns without an artifact.

The model no longer declares the legacy columns, so they are read with raw SQL,
one image and one column at a time. Every run is idempotent: reports whose
artifact already exists are not written again, so an interrupted run can simply
be restarted (``--start-after`` skips the images already done).
"""
from gzip import BadGzipFile
import json
from zlib import error as CompressionError
from datetime import timedelta

from django.core.files.storage import default_storage
from django.core.management.base import BaseCommand, CommandError
from django.db import connection

from core.models import Image, ScanArtifact
from core.services.scan_artifacts import (
    REPORT_KINDS,
    artifact_content_checksum,
    pointer_field,
    recompress_artifact,
    report_checksum,
    store_report_artifact,
)

LEGACY_COLUMNS = {'sbom': 'sbom_data', 'grype': 'grype_data'}
_PROBLEM_PRINT_LIMIT = 50


def legacy_columns():
    """The legacy report columns still present on ``core_image``, by kind."""
    with connection.cursor() as cursor:
        present = {column.name for column in connection.introspection.get_table_description(cursor, 'core_image')}
    return {kind: column for kind, column in LEGACY_COLUMNS.items() if column in present}


def legacy_report_image_ids(columns, start_after=None):
    where = ' OR '.join(f'{column} IS NOT NULL' for column in columns.values())
    params = []
    if start_after:
        where = f'({where}) AND uuid > %s'
        params.append(start_after)
    with connection.cursor() as cursor:
        cursor.execute(f'SELECT uuid FROM core_image WHERE {where} ORDER BY uuid', params)
        return [row[0] for row in cursor.fetchall()]


def load_legacy_report(image_id, column):
    # ::text keeps the driver from building the object twice; json.loads does it once.
    with connection.cursor() as cursor:
        cursor.execute(f'SELECT {column}::text FROM core_image WHERE uuid = %s', [image_id])
        row = cursor.fetchone()
    if row is None or row[0] is None:
        return None
    return json.loads(row[0])


class Command(BaseCommand):
    help = (
        'Write every SBOM/Grype report still stored in core_image to a compressed '
        'artifact (default), check that all of them have one (--verify), or '
        'recompress legacy uncompressed .json artifacts (--recompress).'
    )

    def add_arguments(self, parser):
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument('--verify', action='store_true',
                          help='Check that every report in core_image has an artifact with an equal checksum.')
        mode.add_argument('--recompress', action='store_true',
                          help='Rewrite uncompressed .json artifacts as .json.gz in place.')
        parser.add_argument('--start-after', default=None, help='Resume after this image UUID.')
        parser.add_argument('--limit', type=int, default=None, help='Process at most this many images/artifacts.')
        parser.add_argument('--dry-run', action='store_true', help='Report what would be done without writing.')

    def handle(self, *args, **options):
        if options['recompress']:
            return self._recompress(options)
        if options['verify']:
            return self._verify(options)
        return self._export(options)

    # ------------------------------------------------------------ export
    def _export(self, options):
        columns = legacy_columns()
        if not columns:
            self.stdout.write('The legacy report columns are already dropped; nothing to export.')
            return
        image_ids = legacy_report_image_ids(columns, options['start_after'])
        if options['limit'] is not None:
            image_ids = image_ids[:max(options['limit'], 0)]
        self.stdout.write(f'{len(image_ids)} images hold reports in core_image.')

        stats = {'written': 0, 'existing': 0, 'linked': 0}
        for index, image_id in enumerate(image_ids, 1):
            image = Image.objects.only('pk', 'sbom_artifact', 'grype_artifact').filter(pk=image_id).first()
            if image is None:
                continue
            for kind, column in columns.items():
                payload = load_legacy_report(image_id, column)
                if payload is None:
                    continue
                outcome = self._export_report(image, kind, payload, dry_run=options['dry_run'])
                del payload
                for key in outcome:
                    stats[key] += 1
            if index % 100 == 0 or index == len(image_ids):
                self.stdout.write(f'  {index}/{len(image_ids)} images (last {image_id}) {stats}')
        verb = 'Would write' if options['dry_run'] else 'Wrote'
        self.stdout.write(self.style.SUCCESS(
            f"{verb} {stats['written']} artifacts; {stats['existing']} already stored; "
            f"{stats['linked']} image pointers set."
        ))

    def _export_report(self, image, kind, payload, *, dry_run):
        outcome = []
        field = pointer_field(kind)
        checksum = report_checksum(payload)
        artifact = ScanArtifact.objects.filter(image_id=image.pk, kind=kind, checksum=checksum).first()
        stored_checksum = self._stored_checksum(artifact) if artifact is not None else None
        if stored_checksum == checksum:
            outcome.append('existing')
        else:
            outcome.append('written')
            if dry_run:
                artifact = None
            else:
                if artifact is not None and default_storage.exists(artifact.storage_key):
                    # The legacy database column is still the source of truth during export.
                    default_storage.delete(artifact.storage_key)
                artifact = store_report_artifact(image, kind, payload, touch=False)
                current_id = getattr(image, f'{field}_id')
                if current_id and current_id != artifact.pk:
                    # A newer scan already replaced this report: keep it ordered
                    # behind the current one so "latest" and retention stay right.
                    current = ScanArtifact.objects.filter(pk=current_id).only('created_at').first()
                    if current is not None and artifact.created_at >= current.created_at:
                        ScanArtifact.objects.filter(pk=artifact.pk).update(
                            created_at=current.created_at - timedelta(seconds=1),
                        )
        if getattr(image, f'{field}_id') is None:
            outcome.append('linked')
            if artifact is not None:
                # Conditional update: never overwrite a pointer a concurrent scan just set.
                Image.objects.filter(pk=image.pk, **{f'{field}__isnull': True}).update(**{field: artifact})
                setattr(image, field, artifact)
        return outcome

    # ------------------------------------------------------------ verify
    def _verify(self, options):
        columns = legacy_columns()
        if not columns:
            return self._verify_current_reports(options)
        image_ids = legacy_report_image_ids(columns, options['start_after'])
        if options['limit'] is not None:
            image_ids = image_ids[:max(options['limit'], 0)]
        problems = []
        checked = 0
        for index, image_id in enumerate(image_ids, 1):
            image = Image.objects.only('pk', 'sbom_artifact', 'grype_artifact').filter(pk=image_id).first()
            if image is None:
                continue
            for kind, column in columns.items():
                payload = load_legacy_report(image_id, column)
                if payload is None:
                    continue
                checksum = report_checksum(payload)
                del payload
                checked += 1
                problem = self._check_artifact(image_id, kind, checksum)
                if problem is None and getattr(image, f'{pointer_field(kind)}_id') is None:
                    problem = 'no current-report pointer (run the export without --verify)'
                if problem:
                    problems.append(f'{image_id} {kind}: {problem}')
                    if len(problems) <= _PROBLEM_PRINT_LIMIT:
                        self.stderr.write(f'  {problems[-1]}')
            if index % 100 == 0:
                self.stdout.write(f'  {index}/{len(image_ids)} images verified, {len(problems)} problems')
        self._finish_verify(checked, problems)

    @staticmethod
    def _stored_checksum(artifact):
        try:
            return artifact_content_checksum(artifact)
        except (FileNotFoundError, EOFError, BadGzipFile, CompressionError):
            return None

    def _check_artifact(self, image_id, kind, checksum):
        artifact = ScanArtifact.objects.filter(image_id=image_id, kind=kind, checksum=checksum).first()
        if artifact is None:
            return f'no artifact with checksum {checksum}'
        if not default_storage.exists(artifact.storage_key):
            return f'artifact file {artifact.storage_key} is missing'
        stored = self._stored_checksum(artifact)
        if stored is None:
            return f'artifact file {artifact.storage_key} is unreadable'
        if stored != checksum:
            return f'artifact file {artifact.storage_key} has checksum {stored}, expected {checksum}'
        return None

    def _verify_current_reports(self, options):
        self.stdout.write('The legacy report columns are dropped; verifying the current report files instead.')
        problems = []
        checked = 0
        for kind in REPORT_KINDS:
            field = pointer_field(kind)
            artifact_ids = Image.objects.filter(**{f'{field}__isnull': False}).values_list(f'{field}_id', flat=True)
            for artifact in ScanArtifact.objects.filter(pk__in=artifact_ids).order_by('pk').iterator(chunk_size=200):
                checked += 1
                problem = self._check_artifact(artifact.image_id, kind, artifact.checksum)
                if problem:
                    problems.append(f'{artifact.image_id} {kind}: {problem}')
                    if len(problems) <= _PROBLEM_PRINT_LIMIT:
                        self.stderr.write(f'  {problems[-1]}')
        self._finish_verify(checked, problems)

    def _finish_verify(self, checked, problems):
        if problems:
            raise CommandError(f'{len(problems)} of {checked} reports are not safely stored as artifacts.')
        self.stdout.write(self.style.SUCCESS(f'All {checked} reports have a verified artifact.'))

    # ------------------------------------------------------------ recompress
    def _recompress(self, options):
        artifacts = ScanArtifact.objects.exclude(storage_key__endswith='.gz').order_by('pk')
        if options['limit'] is not None:
            artifacts = artifacts[:max(options['limit'], 0)]
        total = artifacts.count()
        self.stdout.write(f'{total} uncompressed artifacts.')
        if options['dry_run']:
            return
        done = before = after = 0
        failures = []
        for artifact in artifacts.iterator(chunk_size=100):
            try:
                result = recompress_artifact(artifact)
            except (OSError, ValueError) as exc:
                failures.append(f'{artifact.pk} {artifact.storage_key}: {exc}')
                self.stderr.write(f'  {failures[-1]}')
                continue
            if result:
                done += 1
                before += result[0]
                after += result[1]
            if done and done % 100 == 0:
                self.stdout.write(f'  {done}/{total} recompressed, {before - after} bytes freed')
        self.stdout.write(self.style.SUCCESS(
            f'Recompressed {done} artifacts: {before} -> {after} bytes ({before - after} freed).'
        ))
        if failures:
            raise CommandError(f'{len(failures)} artifacts could not be recompressed.')
