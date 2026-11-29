import json
from types import SimpleNamespace
from unittest.mock import patch

from django.test import TestCase

from core.models import Image, ScanArtifact, Vulnerability
from core.services.scan_artifacts import load_image_report
from core.tasks import process_grype_scan_results, scan_image_with_grype
from core.tests.report_storage import TempMediaMixin, attach_reports


SCAN_RESULTS = {
    'matches': [{
        'artifact': {
            'name': 'openssl',
            'version': '3.0.0',
            'type': 'deb',
            'purl': 'pkg:deb/debian/openssl@3.0.0',
            'locations': [],
        },
        'vulnerability': {
            'id': 'CVE-2026-12345',
            'severity': 'high',
            'description': 'test finding',
            'fix': {'state': 'fixed', 'versions': ['3.0.1']},
        },
    }],
}


@patch('core.tasks.update_vulnerability_details_bulk.apply_async',
       return_value=SimpleNamespace(id='enrichment-task'))
class GrypeResultsHandoffTests(TempMediaMixin, TestCase):
    """The Grype report is stored as an artifact; the broker only carries the UUID."""

    def test_processing_loads_stored_results_when_none_passed(self, _apply_async):
        image = attach_reports(
            Image.objects.create(name='registry.example.test/team/api:1.0.0', scan_status='in_process'),
            grype=SCAN_RESULTS,
        )

        result = process_grype_scan_results.run(str(image.uuid), None)

        self.assertEqual(result['status'], 'success')
        self.assertTrue(Vulnerability.objects.filter(vulnerability_id='CVE-2026-12345').exists())
        image.refresh_from_db()
        self.assertEqual(image.scan_status, 'success')

    def test_processing_without_stored_results_fails_cleanly(self, _apply_async):
        image = Image.objects.create(name='registry.example.test/team/api:2.0.0', scan_status='in_process')

        result = process_grype_scan_results.run(str(image.uuid))

        self.assertEqual(result['status'], 'error')
        image.refresh_from_db()
        self.assertEqual(image.scan_status, 'error')

    def test_scan_enqueues_processing_without_report_payload(self, _apply_async):
        sbom = {'artifacts': [{'name': 'openssl', 'version': '3.0.0'}]}
        image = attach_reports(Image.objects.create(name='registry.example.test/team/api:3.0.0'), sbom=sbom)
        grype_inputs = []

        def fake_grype(cmd, **_kwargs):
            with open(cmd[1].removeprefix('sbom:')) as fh:
                grype_inputs.append(json.load(fh))
            with open(cmd[cmd.index('--file') + 1], 'w') as fh:
                json.dump(SCAN_RESULTS, fh)
            return SimpleNamespace(returncode=0, stdout='', stderr='')

        with patch('subprocess.run', side_effect=fake_grype), \
                patch('core.tasks.process_grype_scan_results.delay') as delay:
            result = scan_image_with_grype.run(str(image.uuid))

        self.assertEqual(result['status'], 'success')
        delay.assert_called_once_with(str(image.uuid), None, None)
        self.assertEqual(grype_inputs, [sbom])
        image.refresh_from_db()
        self.assertEqual(load_image_report(image, 'grype'), SCAN_RESULTS)
        self.assertTrue(image.grype_artifact.storage_key.endswith('.json.gz'))
        self.assertEqual(ScanArtifact.objects.filter(image=image, kind='grype').count(), 1)
