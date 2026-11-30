"""Replace-style cluster inventory sync, and rescans of deployed images."""
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase
from rest_framework.test import APITestCase

from core.models import (
    Cluster,
    ClusterImage,
    Image,
    Release,
    Repository,
    RepositoryTag,
    RepositoryTagRelease,
)
from core.services.clusters import INVALID_IMAGE_REFERENCE
from core.tasks import rescan_current_images
from core.tests.report_storage import TempMediaMixin, attach_reports

SBOM = {'artifacts': []}


def _scanned(name):
    image = Image.objects.create(name=name, artifact_reference=name, scan_status='success')
    return attach_reports(image, sbom=SBOM, grype={'matches': []})


class ClusterSyncImagesTests(TempMediaMixin, APITestCase):
    def setUp(self):
        operator = get_user_model().objects.create_user(username='feeder', password='test-password')
        operator.groups.add(Group.objects.create(name='operator'))
        self.client.force_authenticate(operator)
        self.cluster = Cluster.objects.create(name='prod-eu')
        self.kept = _scanned('registry.example/app/api:1.2.3')
        self.gone = _scanned('registry.example/app/legacy:0.9.0')
        for image in (self.kept, self.gone):
            ClusterImage.objects.create(cluster=self.cluster, image=image, source_reference=image.name)
        self.url = f'/api/clusters/{self.cluster.uuid}/sync-images/'

    @patch('core.tasks.generate_sbom_and_create_components.delay')
    def test_inventory_becomes_exactly_the_posted_list(self, delay):
        delay.return_value.id = 'scan-task'
        response = self.client.post(self.url, {'images': [
            'registry.example/app/api:1.2.3',          # already attached, already scanned
            'registry.example/app/worker:2.0.0',       # unknown: created, attached, scanned
            'registry.example/app/worker:2.0.0',       # duplicate ignored
            'not an image',                            # invalid, reported
        ]}, format='json')

        self.assertEqual(response.status_code, 200, response.data)
        summary = response.data['summary']
        self.assertEqual(
            (summary['already_attached'], summary['attached'], summary['created'],
             summary['detached'], summary['inventory_size'], summary['scans_scheduled'], summary['invalid']),
            (1, 1, 1, 1, 2, 1, 1),
        )
        attached = set(ClusterImage.objects.filter(cluster=self.cluster).values_list('image__name', flat=True))
        self.assertEqual(attached, {'registry.example/app/api:1.2.3', 'registry.example/app/worker:2.0.0'})
        self.assertTrue(Image.objects.filter(pk=self.gone.pk).exists(), 'detaching must keep the image')
        delay.assert_called_once()

    def test_invalid_references_get_a_fixed_message(self):
        response = self.client.post(self.url, {'images': ['not an image', 'api:1.0']}, format='json')

        self.assertEqual(response.status_code, 400, response.data)
        self.assertEqual(response.data['invalid'], [
            {'reference': 'not an image', 'error': INVALID_IMAGE_REFERENCE},
            {'reference': 'api:1.0', 'error': INVALID_IMAGE_REFERENCE},
        ])

    def test_empty_inventory_is_refused_unless_explicit(self):
        refused = self.client.post(self.url, {'images': []}, format='json')
        self.assertEqual(refused.status_code, 400)
        self.assertEqual(ClusterImage.objects.filter(cluster=self.cluster).count(), 2)

        cleared = self.client.post(self.url, {'images': [], 'allow_empty': True}, format='json')
        self.assertEqual(cleared.status_code, 200)
        self.assertEqual(ClusterImage.objects.filter(cluster=self.cluster).count(), 0)

    @patch('core.tasks.generate_sbom_and_create_components.delay')
    def test_create_missing_false_reports_unknown_references(self, delay):
        response = self.client.post(self.url, {
            'images': ['registry.example/app/api:1.2.3', 'registry.example/app/new:1.0.0'],
            'create_missing': False,
        }, format='json')

        self.assertEqual(response.data['missing'], ['registry.example/app/new:1.0.0'])
        self.assertFalse(Image.objects.filter(name='registry.example/app/new:1.0.0').exists())
        delay.assert_not_called()


class DeployedImagesRescanTests(TempMediaMixin, TestCase):
    def setUp(self):
        chart = Repository.objects.create(
            name='helm/app', url='https://x/helm/app', repository_type='helm', status=True,
        )
        self.newest = _scanned('registry.example/app:21.31.5')
        self.old_line = _scanned('registry.example/app:21.24.1200')
        self.pinned = _scanned('registry.example/app:21.28.3')
        for tag, image in (('21.31.5', self.newest), ('21.30.9', None), ('21.28.3', self.pinned),
                           ('21.24.1200', self.old_line)):
            repo_tag = RepositoryTag.objects.create(repository=chart, tag=tag, processing_status='success')
            if image:
                image.repository_tags.add(repo_tag)
            if tag == '21.28.3':
                RepositoryTagRelease.objects.create(
                    repository_tag=repo_tag, release=Release.objects.create(name='prod channel'),
                )
        ClusterImage.objects.create(
            cluster=Cluster.objects.create(name='onprem'), image=self.old_line, source_reference=self.old_line.name,
        )

    @patch('core.tasks.scan_image_with_grype.apply_async')
    def test_cluster_and_release_images_are_rescanned_beyond_the_selected_lines(self, apply_async):
        rescan_current_images()
        scheduled = {call.kwargs['args'][0] for call in apply_async.call_args_list}
        self.assertEqual(scheduled, {str(self.newest.pk), str(self.pinned.pk), str(self.old_line.pk)})

    @patch('core.tasks.scan_image_with_grype.apply_async')
    def test_deployed_images_can_be_left_out(self, apply_async):
        rescan_current_images(include_deployed=False)
        scheduled = {call.kwargs['args'][0] for call in apply_async.call_args_list}
        self.assertEqual(scheduled, {str(self.newest.pk)})
