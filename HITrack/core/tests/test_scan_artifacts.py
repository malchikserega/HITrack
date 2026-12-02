"""Raw scanner reports live in storage as artifacts, never in core_image."""
import gzip
import hashlib
import importlib
import io
import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

from django.core.files.base import ContentFile
from django.core.files.storage import default_storage
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase, TransactionTestCase, override_settings
from django.utils import timezone
from django_celery_beat.models import PeriodicTask

from core.models import (
    ComponentVersion,
    ComponentVersionVulnerability,
    Image,
    ScanArtifact,
    ScanRun,
    Vulnerability,
)
from core.services.scan_artifacts import (
    canonical_json_bytes,
    copy_image_report,
    current_report_artifact,
    load_image_report,
    prune_image_artifacts,
    prune_superseded_artifacts,
    recompress_artifact,
    report_checksum,
    store_image_report,
    store_report_artifact,
)
from core.tests.report_storage import TempMediaMixin, attach_reports

SBOM = {'artifacts': [{'name': 'openssl', 'version': '3.0.0', 'type': 'deb'}], 'distro': {'name': 'debian'}}
GRYPE = {
    'descriptor': {'db': {'status': {'built': '2026-04-09T06:44:43Z'}}},
    'matches': [{
        'artifact': {'name': 'openssl', 'version': '3.0.0', 'type': 'deb',
                     'purl': 'pkg:deb/debian/openssl@3.0.0', 'locations': []},
        'vulnerability': {'id': 'CVE-2026-12345', 'severity': 'High', 'fix': {'state': 'fixed', 'versions': ['3.0.1']}},
        'relatedVulnerabilities': [{'id': 'GHSA-aaaa-bbbb-cccc'}],
    }],
}
drop_migration = importlib.import_module('core.migrations.0039_drop_image_report_json')


def _legacy_artifact(image, kind, payload, *, created_at=None):
    """An artifact as written before compression: plain canonical JSON."""
    encoded = canonical_json_bytes(payload)
    checksum = hashlib.sha256(encoded).hexdigest()
    key = f'scan-artifacts/{image.pk}/{kind}/{checksum}.json'
    default_storage.save(key, ContentFile(encoded))
    artifact = ScanArtifact.objects.create(
        image=image, kind=kind, checksum=checksum, storage_key=key, size_bytes=len(encoded),
    )
    if created_at is not None:
        ScanArtifact.objects.filter(pk=artifact.pk).update(created_at=created_at)
        artifact.refresh_from_db()
    return artifact


def _stored_bytes(artifact):
    with default_storage.open(artifact.storage_key, 'rb') as fh:
        return fh.read()


class LegacyColumnsMixin:
    """Re-create the dropped report columns inside the test transaction.

    PostgreSQL DDL is transactional, so they vanish again when the test's
    transaction is rolled back.
    """

    def setUp(self):
        super().setUp()
        with connection.cursor() as cursor:
            cursor.execute('ALTER TABLE core_image ADD COLUMN sbom_data jsonb NULL, ADD COLUMN grype_data jsonb NULL')

    def set_legacy(self, image, *, sbom=None, grype=None):
        with connection.cursor() as cursor:
            cursor.execute(
                'UPDATE core_image SET sbom_data = %s::jsonb, grype_data = %s::jsonb WHERE uuid = %s',
                [json.dumps(sbom) if sbom is not None else None,
                 json.dumps(grype) if grype is not None else None, image.pk],
            )


class AccessorTests(TempMediaMixin, TestCase):
    def setUp(self):
        self.image = Image.objects.create(name='registry.example.test/app:1')

    def test_new_reports_are_gzip_with_checksum_of_canonical_json(self):
        artifact = store_image_report(self.image, 'sbom', SBOM)

        self.assertTrue(artifact.storage_key.endswith(f'/sbom/{artifact.checksum}.json.gz'))
        self.assertEqual(artifact.checksum, hashlib.sha256(canonical_json_bytes(SBOM)).hexdigest())
        raw = _stored_bytes(artifact)
        self.assertEqual(artifact.size_bytes, len(raw))
        self.assertEqual(gzip.decompress(raw), canonical_json_bytes(SBOM))
        self.assertEqual(self.image.sbom_artifact_id, artifact.pk)  # pointer set, saved by the caller
        self.assertIsNone(Image.objects.get(pk=self.image.pk).sbom_artifact_id)

    def test_identical_content_is_deduplicated_and_becomes_latest(self):
        first = store_report_artifact(self.image, 'grype', GRYPE)
        other = store_report_artifact(self.image, 'grype', {'matches': []})
        ScanArtifact.objects.filter(pk=first.pk).update(created_at=timezone.now() - timedelta(days=3))

        again = store_report_artifact(self.image, 'grype', GRYPE)

        self.assertEqual(again.pk, first.pk)
        self.assertEqual(ScanArtifact.objects.filter(image=self.image, kind='grype').count(), 2)
        newest = ScanArtifact.objects.filter(image=self.image, kind='grype').order_by('-created_at').first()
        self.assertEqual(newest.pk, first.pk)
        self.assertNotEqual(newest.pk, other.pk)

    def test_leftover_partial_file_is_replaced_not_trusted(self):
        checksum = report_checksum(SBOM)
        key = f'scan-artifacts/{self.image.pk}/sbom/{checksum}.json.gz'
        default_storage.save(key, ContentFile(gzip.compress(canonical_json_bytes(SBOM))[:20]))

        artifact = store_image_report(self.image, 'sbom', SBOM)

        self.assertEqual(artifact.storage_key, key)
        self.assertEqual(gzip.decompress(_stored_bytes(artifact)), canonical_json_bytes(SBOM))

    def test_reads_legacy_uncompressed_and_gzip_artifacts(self):
        legacy = _legacy_artifact(self.image, 'sbom', SBOM)
        Image.objects.filter(pk=self.image.pk).update(sbom_artifact=legacy)
        self.image.refresh_from_db()
        self.assertEqual(load_image_report(self.image, 'sbom'), SBOM)

        attach_reports(self.image, grype=GRYPE)
        self.assertEqual(load_image_report(self.image, 'grype'), GRYPE)
        self.assertIsNone(load_image_report(Image.objects.create(name='empty'), 'grype'))

    def test_pointer_wins_then_latest_successful_scan_then_newest(self):
        run_ok = ScanRun.objects.create(image=self.image, idempotency_key='ok', status='success',
                                        finished_at=timezone.now() - timedelta(hours=2))
        run_failed = ScanRun.objects.create(image=self.image, idempotency_key='failed', status='failed',
                                            finished_at=timezone.now())
        from_success = store_report_artifact(self.image, 'grype', {'matches': [], 'n': 1}, scan_run=run_ok)
        newest = store_report_artifact(self.image, 'grype', {'matches': [], 'n': 2}, scan_run=run_failed)
        pinned = store_report_artifact(self.image, 'grype', {'matches': [], 'n': 3})
        ScanArtifact.objects.filter(pk=pinned.pk).update(created_at=timezone.now() - timedelta(days=9))

        self.assertEqual(current_report_artifact(self.image, 'grype').pk, from_success.pk)

        Image.objects.filter(pk=self.image.pk).update(grype_artifact=pinned)
        self.image.refresh_from_db()
        self.assertEqual(current_report_artifact(self.image, 'grype').pk, pinned.pk)
        self.assertEqual(load_image_report(self.image, 'grype'), {'matches': [], 'n': 3})

        Image.objects.filter(pk=self.image.pk).update(grype_artifact=None)
        ScanRun.objects.filter(pk=run_ok.pk).update(status='failed')
        self.image.refresh_from_db()
        self.assertEqual(current_report_artifact(self.image, 'grype').pk, newest.pk)

    def test_caller_cache_avoids_reparsing(self):
        attach_reports(self.image, sbom=SBOM)
        cache = {}
        first = load_image_report(self.image, 'sbom', cache=cache)
        with patch('core.services.scan_artifacts.read_artifact') as read:
            second = load_image_report(self.image, 'sbom', cache=cache)
        read.assert_not_called()
        self.assertIs(first, second)

    def test_copy_gives_target_its_own_file(self):
        source = attach_reports(self.image, sbom=SBOM)
        target = Image.objects.create(name='registry.example.test/app:copy')

        copied = copy_image_report(source, target, 'sbom')

        self.assertEqual(copied.checksum, source.sbom_artifact.checksum)
        self.assertNotEqual(copied.storage_key, source.sbom_artifact.storage_key)
        self.assertIn(str(target.pk), copied.storage_key)
        self.assertEqual(target.sbom_artifact_id, copied.pk)
        target.save(update_fields=['sbom_artifact'])
        self.assertEqual(load_image_report(target, 'sbom'), SBOM)
        # A source without a report clears the target's pointer.
        self.assertIsNone(copy_image_report(Image.objects.create(name='none'), target, 'sbom'))
        self.assertIsNone(target.sbom_artifact_id)

    def test_image_has_no_report_columns(self):
        with connection.cursor() as cursor:
            columns = {c.name for c in connection.introspection.get_table_description(cursor, 'core_image')}
        self.assertTrue({'sbom_artifact_id', 'grype_artifact_id'} <= columns)
        self.assertFalse({'sbom_data', 'grype_data'} & columns)


class ReportEndpointTests(TempMediaMixin, TestCase):
    def setUp(self):
        from django.contrib.auth import get_user_model
        from rest_framework.test import APIClient

        self.client = APIClient()
        self.client.force_authenticate(get_user_model().objects.create_user(username='viewer', is_staff=True))
        self.image = Image.objects.create(name='registry.example.test/app:1')

    def test_sbom_and_grype_are_served_from_the_artifact(self):
        attach_reports(self.image, sbom=SBOM)
        legacy = _legacy_artifact(self.image, 'grype', GRYPE)
        Image.objects.filter(pk=self.image.pk).update(grype_artifact=legacy)

        sbom = self.client.get(f'/api/images/{self.image.uuid}/sbom/')
        grype = self.client.get(f'/api/images/{self.image.uuid}/grype/')

        self.assertEqual(sbom.status_code, 200)
        self.assertEqual(sbom['Content-Type'], 'application/json')
        self.assertEqual(json.loads(b''.join(sbom.streaming_content)), SBOM)
        self.assertEqual(json.loads(b''.join(grype.streaming_content)), GRYPE)

    def test_missing_report_is_404(self):
        self.assertEqual(self.client.get(f'/api/images/{self.image.uuid}/sbom/').status_code, 404)
        artifact = store_image_report(self.image, 'grype', GRYPE)
        self.image.save(update_fields=['grype_artifact'])
        default_storage.delete(artifact.storage_key)
        self.assertEqual(self.client.get(f'/api/images/{self.image.uuid}/grype/').status_code, 404)

    def test_has_sbom_and_has_grype_follow_the_pointers(self):
        from core.serializers import ImageSerializer

        attach_reports(self.image, sbom=SBOM)
        data = ImageSerializer(Image.objects.get(pk=self.image.pk)).data
        self.assertEqual((data['has_sbom'], data['has_grype']), (True, False))


class ExportCommandTests(LegacyColumnsMixin, TempMediaMixin, TestCase):
    def _export(self, *args):
        out = io.StringIO()
        call_command('export_image_reports_to_artifacts', *args, stdout=out, stderr=io.StringIO())
        return out.getvalue()

    def test_export_writes_compressed_artifacts_and_links_images(self):
        image = Image.objects.create(name='registry.example.test/app:1')
        only_sbom = Image.objects.create(name='registry.example.test/app:2')
        self.set_legacy(image, sbom=SBOM, grype=GRYPE)
        self.set_legacy(only_sbom, sbom={'artifacts': []})

        self._export()

        image.refresh_from_db()
        only_sbom.refresh_from_db()
        self.assertEqual(load_image_report(image, 'sbom'), SBOM)
        self.assertEqual(load_image_report(image, 'grype'), GRYPE)
        self.assertEqual(image.sbom_artifact.checksum, report_checksum(SBOM))
        self.assertTrue(image.grype_artifact.storage_key.endswith('.json.gz'))
        self.assertIsNotNone(only_sbom.sbom_artifact_id)
        self.assertIsNone(only_sbom.grype_artifact_id)
        self.assertEqual(ScanArtifact.objects.count(), 3)

    def test_export_is_idempotent(self):
        image = Image.objects.create(name='registry.example.test/app:1')
        self.set_legacy(image, sbom=SBOM, grype=GRYPE)
        self._export()
        keys = set(ScanArtifact.objects.values_list('storage_key', flat=True))

        output = self._export()

        self.assertIn('Wrote 0 artifacts; 2 already stored; 0 image pointers set', output)
        self.assertEqual(set(ScanArtifact.objects.values_list('storage_key', flat=True)), keys)

    def test_existing_legacy_artifact_is_reused_not_rewritten(self):
        image = Image.objects.create(name='registry.example.test/app:1')
        legacy = _legacy_artifact(image, 'sbom', SBOM)
        self.set_legacy(image, sbom=SBOM)

        self._export()

        image.refresh_from_db()
        self.assertEqual(image.sbom_artifact_id, legacy.pk)
        self.assertEqual(ScanArtifact.objects.count(), 1)

    def test_report_superseded_by_a_newer_scan_is_kept_behind_the_current_one(self):
        image = attach_reports(Image.objects.create(name='registry.example.test/app:1'), grype=GRYPE)
        current = image.grype_artifact
        old_report = {'matches': [], 'descriptor': {'name': 'old'}}
        self.set_legacy(image, grype=old_report)

        self._export()

        image.refresh_from_db()
        self.assertEqual(image.grype_artifact_id, current.pk)
        exported = ScanArtifact.objects.get(image=image, checksum=report_checksum(old_report))
        self.assertLess(exported.created_at, current.created_at)

    def test_resume_after_skips_done_images(self):
        first, second = sorted(
            [Image.objects.create(name='a'), Image.objects.create(name='b')], key=lambda image: str(image.pk),
        )
        self.set_legacy(first, sbom=SBOM)
        self.set_legacy(second, sbom=SBOM)

        self._export('--start-after', str(first.pk))

        self.assertFalse(ScanArtifact.objects.filter(image=first).exists())
        self.assertTrue(ScanArtifact.objects.filter(image=second).exists())

    def test_dry_run_writes_nothing(self):
        image = Image.objects.create(name='registry.example.test/app:1')
        self.set_legacy(image, sbom=SBOM)
        self._export('--dry-run')
        self.assertFalse(ScanArtifact.objects.exists())
        image.refresh_from_db()
        self.assertIsNone(image.sbom_artifact_id)

    def test_verify_passes_only_when_every_report_has_an_equal_artifact(self):
        image = Image.objects.create(name='registry.example.test/app:1')
        self.set_legacy(image, sbom=SBOM, grype=GRYPE)
        with self.assertRaisesMessage(CommandError, '2 of 2 reports'):
            self._export('--verify')

        self._export()
        self.assertIn('All 2 reports have a verified artifact', self._export('--verify'))

    def test_verify_catches_a_missing_file_and_a_mismatched_artifact(self):
        image = Image.objects.create(name='registry.example.test/app:1')
        self.set_legacy(image, sbom=SBOM, grype=GRYPE)
        self._export()
        image.refresh_from_db()

        default_storage.delete(image.sbom_artifact.storage_key)
        with self.assertRaisesMessage(CommandError, '1 of 2 reports'):
            self._export('--verify')

        self._export()  # rewrites the missing file
        grype_key = image.grype_artifact.storage_key
        default_storage.delete(grype_key)
        default_storage.save(grype_key, ContentFile(gzip.compress(b'{"matches":[]}')))
        with self.assertRaisesMessage(CommandError, '1 of 2 reports'):
            self._export('--verify')
        self._export()  # repairs the mismatched file without changing the pointer
        self.assertIn('All 2 reports have a verified artifact', self._export('--verify'))
        image.refresh_from_db()
        self.assertEqual(image.grype_artifact.storage_key, grype_key)

    def test_verify_catches_a_changed_db_report(self):
        image = Image.objects.create(name='registry.example.test/app:1')
        self.set_legacy(image, sbom=SBOM)
        self._export()
        self.set_legacy(image, sbom={'artifacts': [{'name': 'changed'}]})
        with self.assertRaisesMessage(CommandError, '1 of 1 reports'):
            self._export('--verify')


class DropMigrationGuardTests(LegacyColumnsMixin, TempMediaMixin, TestCase):
    def test_refuses_while_a_report_has_no_artifact(self):
        image = Image.objects.create(name='registry.example.test/app:1')
        self.set_legacy(image, sbom=SBOM, grype=GRYPE)

        self.assertEqual(drop_migration.unexported_report_counts(connection), {'SBOM': 1, 'Grype': 1})
        with self.assertRaisesMessage(RuntimeError, 'export_image_reports_to_artifacts'):
            drop_migration.refuse_if_reports_not_exported(None, SimpleNamespace(connection=connection))

        call_command('export_image_reports_to_artifacts', stdout=io.StringIO())
        drop_migration.refuse_if_reports_not_exported(None, SimpleNamespace(connection=connection))

    def test_guard_runs_before_the_columns_are_dropped(self):
        operations = drop_migration.Migration.operations
        self.assertIs(operations[0].code, drop_migration.refuse_if_reports_not_exported)
        self.assertEqual([op.name for op in operations[1:]], ['sbom_data', 'grype_data'])


class DropMigrationGuardWithoutColumnsTests(TestCase):
    def test_noop_once_columns_are_gone(self):
        self.assertEqual(drop_migration.unexported_report_counts(connection), {})
        drop_migration.refuse_if_reports_not_exported(None, SimpleNamespace(connection=connection))


class RecompressTests(TempMediaMixin, TestCase):
    def setUp(self):
        self.image = Image.objects.create(name='registry.example.test/app:1')

    def test_recompress_rewrites_in_place_and_removes_the_old_file(self):
        artifact = _legacy_artifact(self.image, 'sbom', SBOM)
        Image.objects.filter(pk=self.image.pk).update(sbom_artifact=artifact)
        old_key = artifact.storage_key

        call_command('export_image_reports_to_artifacts', '--recompress', stdout=io.StringIO())

        artifact.refresh_from_db()
        self.assertEqual(artifact.storage_key, old_key + '.gz')
        self.assertEqual(artifact.size_bytes, default_storage.size(artifact.storage_key))
        self.assertEqual(artifact.checksum, report_checksum(SBOM))
        self.assertFalse(default_storage.exists(old_key))
        self.image.refresh_from_db()
        self.assertEqual(load_image_report(self.image, 'sbom'), SBOM)
        self.assertIsNone(recompress_artifact(artifact))  # already compressed

    def test_corrupt_file_is_left_untouched(self):
        artifact = _legacy_artifact(self.image, 'sbom', SBOM)
        default_storage.delete(artifact.storage_key)
        default_storage.save(artifact.storage_key, ContentFile(b'{"artifacts":"tampered"}'))

        with self.assertRaises(ValueError):
            recompress_artifact(artifact)
        with self.assertRaises(CommandError):
            call_command('export_image_reports_to_artifacts', '--recompress', stdout=io.StringIO(), stderr=io.StringIO())

        artifact.refresh_from_db()
        self.assertTrue(artifact.storage_key.endswith('.json'))
        self.assertTrue(default_storage.exists(artifact.storage_key))
        self.assertFalse(default_storage.exists(artifact.storage_key + '.gz'))


class RetentionTests(TempMediaMixin, TestCase):
    def setUp(self):
        self.image = Image.objects.create(name='registry.example.test/app:1')
        now = timezone.now()
        self.artifacts = []
        for age in (4, 3, 2, 1):  # oldest first
            artifact = store_report_artifact(self.image, 'sbom', {'artifacts': [], 'age': age})
            ScanArtifact.objects.filter(pk=artifact.pk).update(created_at=now - timedelta(days=age))
            self.artifacts.append(artifact)

    def _remaining(self):
        return set(ScanArtifact.objects.filter(image=self.image).values_list('pk', flat=True))

    def test_keeps_newest_n_and_the_current_report_and_deletes_files(self):
        oldest, second, third, newest = self.artifacts
        Image.objects.filter(pk=self.image.pk).update(sbom_artifact=oldest)

        with self.captureOnCommitCallbacks(execute=True):
            deleted = prune_image_artifacts(self.image.pk, keep=2)

        self.assertEqual(deleted, 1)
        self.assertEqual(self._remaining(), {oldest.pk, third.pk, newest.pk})
        self.assertFalse(default_storage.exists(second.storage_key))
        self.assertTrue(default_storage.exists(oldest.storage_key))

    @override_settings(SCAN_ARTIFACT_RETENTION=1)
    def test_daily_task_uses_the_setting(self):
        from core.tasks import prune_scan_artifacts

        with self.captureOnCommitCallbacks(execute=True):
            result = prune_scan_artifacts()

        self.assertEqual(result['artifacts_deleted'], 3)
        self.assertEqual(self._remaining(), {self.artifacts[-1].pk})

    def test_never_keeps_fewer_than_one(self):
        prune_superseded_artifacts(keep=0)
        self.assertEqual(self._remaining(), {self.artifacts[-1].pk})

    def test_daily_schedule_is_installed(self):
        task = PeriodicTask.objects.get(name='HITrack: Daily pruning of superseded scan artifacts')
        self.assertEqual(task.task, 'Prune Scan Artifacts')
        self.assertEqual((task.crontab.hour, task.crontab.minute), ('6', '15'))

    def test_deleting_an_image_removes_its_files(self):
        keys = [artifact.storage_key for artifact in self.artifacts]
        with self.captureOnCommitCallbacks(execute=True):
            self.image.delete()
        self.assertFalse(any(default_storage.exists(key) for key in keys))


@patch('core.tasks.update_vulnerability_details_bulk.apply_async', return_value=SimpleNamespace(id='enrichment'))
class GrypeArtifactPathTests(TempMediaMixin, TestCase):
    def test_processing_reads_the_artifact_and_prunes_superseded_reports(self, _apply_async):
        image = Image.objects.create(name='registry.example.test/app:1', scan_status='in_process')
        for n in range(3):
            store_report_artifact(image, 'grype', {'matches': [], 'n': n})
        attach_reports(image, grype=GRYPE)

        with self.captureOnCommitCallbacks(execute=True):
            result = process_grype_scan_results_run(image)

        self.assertEqual(result['status'], 'success')
        image.refresh_from_db()
        self.assertEqual(image.scan_status, 'success')
        self.assertTrue(Vulnerability.objects.filter(vulnerability_id='CVE-2026-12345').exists())
        self.assertEqual(image.vulnerability_summary['schema_version'], 2)
        self.assertIsNotNone(image.grype_db_built)
        remaining = ScanArtifact.objects.filter(image=image, kind='grype')
        self.assertEqual(remaining.count(), 2)
        self.assertIn(image.grype_artifact_id, set(remaining.values_list('pk', flat=True)))

    def test_fix_availability_recalculation_reads_reports_from_storage(self, _apply_async):
        image = attach_reports(Image.objects.create(name='registry.example.test/app:1', scan_status='in_process'),
                               grype=GRYPE)
        process_grype_scan_results_run(image)
        cvv = ComponentVersionVulnerability.objects.get(vulnerability__vulnerability_id='CVE-2026-12345')
        ComponentVersionVulnerability.objects.filter(pk=cvv.pk).update(fixable=False, fix_versions=[])

        from core.tasks import recalculate_vulnerability_fix_availability
        result = recalculate_vulnerability_fix_availability()

        self.assertEqual(result['summary']['images_with_grype_matches'], 1)
        self.assertEqual(result['summary']['cvvs_updated'], 1)
        cvv.refresh_from_db()
        self.assertTrue(cvv.fixable)
        self.assertEqual(cvv.fix_versions, ['3.0.1'])

    def test_summary_command_rebuilds_from_artifacts(self, _apply_async):
        image = attach_reports(Image.objects.create(name='registry.example.test/app:1'), grype=GRYPE)
        Image.objects.filter(pk=image.pk).update(vulnerability_summary={'schema_version': 1})

        call_command('backfill_image_vulnerability_summaries', stdout=io.StringIO())

        image.refresh_from_db()
        self.assertEqual(image.vulnerability_summary['schema_version'], 2)
        self.assertEqual(image.vulnerability_summary['findings'], 1)

    def test_rematch_candidates_require_a_stored_sbom(self, _apply_async):
        from core.services.threat_intel_rematch import plan_threat_intel_rematch

        with_sbom = attach_reports(Image.objects.create(name='reg/with:1', scan_status='success'), sbom=SBOM)
        without = Image.objects.create(name='reg/without:1', scan_status='success')
        component_version = ComponentVersion.objects.create(
            component=_component('litellm', 'pypi'), version='1.0', purl='pkg:pypi/litellm@1.0',
        )
        component_version.images.add(with_sbom, without)
        summary = {'supply_chain_this_week': {'entries': [{
            'advisory_id': 'GHSA-1', 'type': 'reviewed', 'ecosystem': 'PyPI', 'packages': ['PyPI/litellm'],
            'published_at': timezone.now().isoformat(),
        }]}}

        image_ids, _ = plan_threat_intel_rematch(
            summary, package_lookup=lambda _identifier: set(), images=Image.objects.filter(sbom_artifact__isnull=False),
        )

        self.assertEqual(image_ids, [with_sbom.pk])


def process_grype_scan_results_run(image):
    from core.tasks import process_grype_scan_results

    return process_grype_scan_results.run(str(image.uuid))


def _component(name, component_type):
    from core.models import Component
    from core.services.purl import component_identity

    return Component.objects.create(
        name=name, type=component_type,
        identity=component_identity(f'pkg:{component_type}/{name}@1.0', component_type, name),
    )


@patch('core.tasks.update_vulnerability_details_bulk.apply_async', return_value=SimpleNamespace(id='enrichment'))
class ScanPipelineEndToEndTests(TempMediaMixin, TestCase):
    """Syft -> parse -> Grype -> processing with mocked scanners, run synchronously."""

    def _run_pipeline(self, image, grype_report):
        from core import tasks

        grype_inputs = []

        def fake_run(cmd, **_kwargs):
            if cmd[:3] == ['docker', 'image', 'inspect']:
                return SimpleNamespace(returncode=0, stdout='', stderr='')
            if cmd[0] == 'syft':
                path = cmd[cmd.index('--output') + 1].removeprefix('json=')
                with open(path, 'w') as fh:
                    json.dump(SBOM, fh)
                return SimpleNamespace(returncode=0, stdout='', stderr='')
            if cmd[0] == 'grype':
                with open(cmd[1].removeprefix('sbom:')) as fh:
                    grype_inputs.append(json.load(fh))
                with open(cmd[cmd.index('--file') + 1], 'w') as fh:
                    json.dump(grype_report, fh)
                return SimpleNamespace(returncode=0, stdout='', stderr='')
            raise AssertionError(f'unexpected command {cmd}')

        with patch('subprocess.run', side_effect=fake_run), \
                patch.object(tasks.parse_sbom_and_create_components, 'delay',
                             side_effect=lambda *a: tasks.parse_sbom_and_create_components(*a)), \
                patch.object(tasks.scan_image_with_grype, 'delay',
                             side_effect=lambda *a: tasks.scan_image_with_grype(*a)), \
                patch.object(tasks.process_grype_scan_results, 'delay',
                             side_effect=lambda *a: tasks.process_grype_scan_results(*a)), \
                self.captureOnCommitCallbacks(execute=True):
            result = tasks.generate_sbom_and_create_components(image_uuid=str(image.uuid), allow_reuse=False)
        return result, grype_inputs

    def test_reports_are_stored_as_artifacts_of_the_scan_run(self, _apply_async):
        image = Image.objects.create(name='registry.example.test/team/app:1.0', digest='sha256:' + 'ab' * 32)

        result, grype_inputs = self._run_pipeline(image, GRYPE)

        self.assertEqual(result['status'], 'success')
        self.assertEqual(grype_inputs, [SBOM])
        image.refresh_from_db()
        self.assertEqual(image.scan_status, 'success')
        self.assertEqual(load_image_report(image, 'sbom'), SBOM)
        self.assertEqual(load_image_report(image, 'grype'), GRYPE)
        self.assertEqual(image.os_distro_name, 'debian')
        run = ScanRun.objects.get(image=image)
        self.assertEqual(run.status, 'success')
        self.assertEqual(image.sbom_artifact.scan_run_id, run.pk)
        self.assertEqual(image.grype_artifact.scan_run_id, run.pk)
        self.assertTrue(all(key.endswith('.json.gz') for key in
                            ScanArtifact.objects.filter(image=image).values_list('storage_key', flat=True)))
        self.assertTrue(image.component_versions.filter(component__name='openssl').exists())
        self.assertTrue(Vulnerability.objects.filter(vulnerability_id='CVE-2026-12345').exists())

    @override_settings(SCAN_ARTIFACT_RETENTION=1)
    def test_rescan_with_new_findings_keeps_only_the_current_reports(self, _apply_async):
        image = Image.objects.create(name='registry.example.test/team/app:1.0', digest='sha256:' + 'cd' * 32)
        self._run_pipeline(image, GRYPE)
        first_grype = Image.objects.get(pk=image.pk).grype_artifact

        changed = {**GRYPE, 'descriptor': {'db': {'status': {'built': '2026-05-01T00:00:00Z'}}}}
        self._run_pipeline(image, changed)

        image.refresh_from_db()
        self.assertEqual(load_image_report(image, 'grype'), changed)
        self.assertEqual(ScanArtifact.objects.filter(image=image, kind='grype').count(), 1)
        self.assertEqual(ScanArtifact.objects.filter(image=image, kind='sbom').count(), 1)
        self.assertFalse(default_storage.exists(first_grype.storage_key))


class ScanReportStorageUpgradeTests(TempMediaMixin, TransactionTestCase):
    def test_upgrade_exports_legacy_rows_and_can_be_rerun(self):
        before = ('core', '0037_schedule_root_cause_analytics_snapshot')
        executor = MigrationExecutor(connection)
        latest = executor.loader.graph.leaf_nodes()

        def upgrade_latest():
            MigrationExecutor(connection).migrate(latest)

        self.addCleanup(upgrade_latest)
        executor.migrate([before])
        historical_image = executor.loader.project_state([before]).apps.get_model('core', 'Image')
        legacy = historical_image.objects.create(name='legacy-app', sbom_data=SBOM, grype_data=GRYPE)

        call_command('upgrade_scan_report_storage', stdout=io.StringIO())
        image = Image.objects.get(pk=legacy.pk)
        self.assertEqual(load_image_report(image, 'sbom'), SBOM)
        self.assertEqual(load_image_report(image, 'grype'), GRYPE)
        self.assertEqual(drop_migration.unexported_report_counts(connection), {})

        call_command('upgrade_scan_report_storage', stdout=io.StringIO())
        image.refresh_from_db()
        self.assertEqual(ScanArtifact.objects.filter(image=image).count(), 2)
