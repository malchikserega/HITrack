from io import BytesIO
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.urls import reverse
from openpyxl import load_workbook
from rest_framework.test import APIClient

from core.services.vulnerability_reports import build_report_job
from core.tests.report_storage import TempMediaMixin, attach_reports
from core.utils.image_vulnerability_summary import build_grype_vulnerability_summary
from core.models import (
    Cluster,
    ClusterImage,
    Component,
    ComponentVersion,
    ComponentVersionVulnerability,
    Image,
    Release,
    Repository,
    RepositoryTag,
    RepositoryTagRelease,
    Vulnerability,
)


@override_settings(CACHES={
    'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'},
})
class ReportGeneratorTests(TempMediaMixin, TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user('report-user')
        self.client.force_authenticate(self.user)
        self.image = Image.objects.create(name='registry.example.com/api:1.0.0', scan_status='success')
        component = Component.objects.create(name='openssl', type='deb')
        component_version = ComponentVersion.objects.create(component=component, version='3.0.0')
        component_version.images.add(self.image)
        vulnerability = Vulnerability.objects.create(
            vulnerability_id='CVE-2024-0001', severity='HIGH',
        )
        ComponentVersionVulnerability.objects.create(
            component_version=component_version,
            vulnerability=vulnerability,
            fixable=True,
            fix='3.0.1',
        )

    def test_generates_xlsx_for_selected_image_with_uuid_primary_key(self):
        response = self.client.post(
            reverse('generate-report'),
            {'image_uuids': [str(self.image.uuid)]},
            format='json',
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response['Content-Type'],
            'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        )
        workbook = load_workbook(BytesIO(b''.join(response.streaming_content)))
        rows = list(workbook.active.iter_rows(values_only=True))
        self.assertEqual(rows[0][0], 'Image Name')
        self.assertEqual(rows[1], (
            self.image.name, 'openssl', 'deb', '3.0.0',
            'CVE-2024-0001', 'HIGH', '3.0.1',
        ))

    def test_generates_xlsx_for_cluster_images(self):
        cluster = Cluster.objects.create(name='production aks')
        ClusterImage.objects.create(
            cluster=cluster,
            image=self.image,
            source_reference=self.image.name,
        )

        response = self.client.post(
            reverse('generate-report'),
            {'cluster_uuid': str(cluster.uuid)},
            format='json',
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            'filename="cluster_production_aks_vulnerability_report_',
            response['Content-Disposition'],
        )
        workbook = load_workbook(BytesIO(b''.join(response.streaming_content)))
        rows = list(workbook.active.iter_rows(values_only=True))
        self.assertEqual(rows[1][0], self.image.name)

    def test_rejects_multiple_report_sources(self):
        cluster = Cluster.objects.create(name='production')

        response = self.client.post(
            reverse('generate-report'),
            {'cluster_uuid': str(cluster.uuid), 'image_uuids': [str(self.image.uuid)]},
            format='json',
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn('exactly one report source', response.data['error'])


    def test_report_uses_image_scoped_findings_and_lists_coverage(self):
        clean = Image.objects.create(name='registry.example.test/clean:1', scan_status='success')
        failed = Image.objects.create(name='registry.example.test/failed:1', scan_status='error')
        unscanned = Image.objects.create(name='registry.example.test/unscanned:1')
        dirty = self.image
        dirty.scan_status = 'success'
        component_version = ComponentVersion.objects.get()
        component_version.images.add(clean, failed)
        for image, matches in (
            (clean, []),
            (dirty, [{
                'artifact': {'name': 'openssl', 'type': 'deb', 'version': '3.0.0'},
                'vulnerability': {'id': 'CVE-2024-0001', 'severity': 'High', 'fix': {'versions': ['3.0.2']}},
            }]),
        ):
            report = {'matches': matches}
            attach_reports(image, grype=report)
            image.vulnerability_summary = build_grype_vulnerability_summary(report)
            image.save(update_fields=['scan_status', 'vulnerability_summary'])

        selection = {'image_uuids': [str(image.pk) for image in (dirty, clean, failed, unscanned)]}
        coverage = self.client.post(reverse('report-coverage'), selection, format='json')
        self.assertEqual(coverage.data, {
            'total': 4, 'with_findings': 1, 'clean': 1, 'failed': 1,
            'unscanned': 1, 'pending': 0, 'unknown': 0,
        })
        detail = self.client.get(reverse('image-vulnerabilities', args=[clean.pk]))
        self.assertEqual(detail.data['count'], 0)

        response = self.client.post(reverse('generate-report'), selection, format='json')
        workbook = load_workbook(BytesIO(b''.join(response.streaming_content)))
        rows = {row[0]: row for row in list(workbook.active.values)[1:]}
        self.assertEqual(rows[dirty.name][4:], ('CVE-2024-0001', 'HIGH', '3.0.2'))
        self.assertIsNone(rows[clean.name][4])
        self.assertIsNone(rows[failed.name][4])
        coverage_rows = {row[0]: row for row in list(workbook['Scan Coverage'].values)[1:]}
        self.assertEqual(coverage_rows[clean.name][3], 'No findings in available scan')
        self.assertEqual(coverage_rows[failed.name][2], 'Error')

    def test_cluster_and_release_coverage_count_each_image_once(self):
        cluster = Cluster.objects.create(name='coverage cluster')
        release = Release.objects.create(name='coverage release')
        repo = Repository.objects.create(name='coverage', url='https://registry.example.test/coverage')
        tags = [RepositoryTag.objects.create(repository=repo, tag=tag) for tag in ('1', '2')]
        for tag in tags:
            RepositoryTagRelease.objects.create(repository_tag=tag, release=release)

        for index in range(2):
            image = Image.objects.create(name=f'registry.example.test/unscanned:{index}')
            image.repository_tags.add(*tags)
            ClusterImage.objects.create(cluster=cluster, image=image, source_reference=image.name)

        for selection in ({'cluster_uuid': str(cluster.pk)}, {'release_uuid': str(release.pk)}):
            response = self.client.post(reverse('report-coverage'), selection, format='json')
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data['total'], 2)
            self.assertEqual(response.data['unscanned'], 2)

    @patch('core.tasks.generate_vulnerability_report.delay')
    def test_queued_report_is_downloadable_only_by_its_owner(self, delay):
        with TemporaryDirectory() as directory, override_settings(VULNERABILITY_REPORT_ROOT=directory):
            selection = {'image_uuids': [str(self.image.pk)]}
            response = self.client.post(reverse('queue-report'), selection, format='json')
            self.assertEqual(response.status_code, 202)
            job_id = response.data['uuid']
            delay.assert_called_once_with(str(job_id))
            download = reverse('download-report', args=[job_id])
            self.assertEqual(self.client.get(download).status_code, 409)

            build_report_job(job_id)
            response = self.client.get(download)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(load_workbook(BytesIO(b''.join(response.streaming_content))).active['A2'].value, self.image.name)

            self.client.force_authenticate(User.objects.create_user('another-user'))
            self.assertEqual(self.client.get(download).status_code, 404)
            self.assertEqual(self.client.get(reverse('report-job', args=[job_id])).status_code, 404)
            self.assertIsNone(self.client.get(reverse('queue-report')).data)
