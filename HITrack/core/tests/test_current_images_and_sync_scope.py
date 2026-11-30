"""Weekly Grype rescan of current images, and tracked-key-only JFrog sync."""
import json
from unittest.mock import patch

from django.test import TestCase
from django_celery_beat.models import CrontabSchedule, PeriodicTask

from core.models import ContainerRegistry, Image, Repository, RepositoryTag
from core.services.jfrog_discovery import sync_jfrog_registry_repositories
from core.services.scans import claim_scan, queue_scan
from core.tests.report_storage import TempMediaMixin, attach_reports
from core.tasks import (
    _current_image_ids,
    _nightly_selection_policy,
    rescan_current_images,
    sync_jfrog_repositories,
)

SBOM = {'artifacts': [{'name': 'keycloak'}]}


def _chart(name, *, enabled=True):
    return Repository.objects.create(
        name=name, url=f'https://registry.example/{name}', repository_type='helm', status=enabled,
    )


def _tag(repository, tag, *images):
    repo_tag = RepositoryTag.objects.create(repository=repository, tag=tag, processing_status='success')
    for image in images:
        image.repository_tags.add(repo_tag)
    return repo_tag


def _image(name, *, sbom=True, digest=None):
    image = Image.objects.create(
        name=name, digest=digest or f'sha256:{abs(hash(name)):064x}'[:71], scan_status='success',
    )
    return attach_reports(image, sbom=SBOM) if sbom else image


class CurrentImageSelectionTests(TempMediaMixin, TestCase):
    def setUp(self):
        self.chart = _chart('helm-stable/auth-service')
        self.old_line = _image('registry.example/auth:5.4.60')
        self.prev_line = _image('registry.example/auth:5.5.18')
        self.superseded = _image('registry.example/auth:5.6.19')
        self.newest = _image('registry.example/auth:5.6.20')
        _tag(self.chart, '5.4.60', self.old_line)
        _tag(self.chart, '5.5.18', self.prev_line)
        _tag(self.chart, '5.6.19', self.superseded)
        _tag(self.chart, '5.6.20', self.newest)

        # A long-dormant chart whose single tag still ships a third-party image.
        self.dormant = _chart('helm-stable/keycloak')
        self.keycloak = _image('docker.io/bitnamilegacy/keycloak:18.0.2-debian-11-r28')
        _tag(self.dormant, '9.8.1', self.keycloak)

    def test_newest_tag_of_the_two_newest_release_lines_plus_dormant_charts(self):
        selected = _current_image_ids(dict(_nightly_selection_policy()))
        self.assertEqual(selected, {self.newest.pk, self.prev_line.pk, self.keycloak.pk})

    def test_disabled_repositories_are_skipped(self):
        Repository.objects.filter(pk=self.dormant.pk).update(status=False)
        self.assertNotIn(self.keycloak.pk, _current_image_ids(dict(_nightly_selection_policy())))

    def test_policy_follows_the_enabled_nightly_repository_scan(self):
        schedule = CrontabSchedule.objects.create(minute='0', hour='4')
        PeriodicTask.objects.create(
            name='Scan repos', task='Periodic Repository Scan', crontab=schedule,
            kwargs=json.dumps({'selection_mode': 'latest_per_release_line',
                               'release_line_depth': 2, 'release_lines_limit': 1}),
        )
        policy = _nightly_selection_policy()
        self.assertEqual(policy['release_lines_limit'], 1)
        self.assertEqual(_current_image_ids(policy), {self.newest.pk, self.keycloak.pk})

    @patch('core.tasks.scan_image_with_grype.apply_async')
    def test_rescan_schedules_grype_from_sbom_once_per_image(self, apply_async):
        shared_chart = _chart('helm-public/auth-service')
        _tag(shared_chart, '5.6.20', self.newest)  # same image reachable from two chart repos
        no_sbom = _image('registry.example/auth-spi:5.6.20', sbom=False)
        self.newest.repository_tags.first().images.add(no_sbom)

        result = rescan_current_images()

        scheduled = {call.kwargs['args'][0] for call in apply_async.call_args_list}
        self.assertEqual(scheduled, {str(self.newest.pk), str(self.prev_line.pk), str(self.keycloak.pk)})
        self.assertEqual(result['images_scheduled'], 3)

    @patch('core.tasks.scan_image_with_grype.apply_async')
    def test_live_scans_are_skipped_and_cap_is_respected(self, apply_async):
        Image.objects.filter(pk=self.newest.pk).update(scan_status='in_process')
        run, _ = queue_scan(self.newest)
        claim_scan(run.pk)

        rescan_current_images(max_images=1)

        self.assertEqual(apply_async.call_count, 1)
        self.assertNotEqual(apply_async.call_args.kwargs['args'][0], str(self.newest.pk))

    def test_unknown_policy_override_is_rejected(self):
        with self.assertRaises(ValueError):
            rescan_current_images(release_lines=3)


class TrackedKeySyncScopeTests(TestCase):
    def setUp(self):
        self.registry = ContainerRegistry.objects.create(
            name='artifactory', provider='jfrog', api_url='https://jfrog.example.test/artifactory',
        )

    @patch('core.services.jfrog_discovery.get_repo_images')
    @patch('core.services.jfrog_discovery.get_catalog', return_value=([], None))
    @patch('core.services.jfrog_discovery.get_repositories_rest')
    @patch('core.services.jfrog_discovery.get_bearer_token', return_value='basic-token')
    def test_repo_keys_limit_discovery_to_the_selected_keys(self, _token, get_repo_keys, _catalog, get_repo_images):
        get_repo_keys.side_effect = lambda _url, _token, package_type: (
            [] if package_type == 'docker' else [
                ('helm-stable', 'https://jfrog.example.test/artifactory/helm-stable'),
                ('helm-dev-unstable', 'https://jfrog.example.test/artifactory/helm-dev-unstable'),
            ]
        )
        get_repo_images.side_effect = lambda *args, **kwargs: [
            (f'{args[1]}/chart-a', f'https://jfrog.example.test/artifactory/{args[1]}/chart-a', 'helm', args[1]),
        ]

        result = sync_jfrog_registry_repositories(
            self.registry, repo_keys=['helm-stable', 'helm-retired'],
        )

        self.assertEqual(list(Repository.objects.values_list('name', flat=True)), ['helm-stable/chart-a'])
        self.assertEqual(result['status'], 'partial')
        self.assertTrue(any(error.get('repo_key') == 'helm-retired' for error in result['errors']))

    @patch('core.services.jfrog_discovery.get_repo_images')
    @patch('core.services.jfrog_discovery.get_catalog', return_value=(['vendor/old-toolset', 'kept/base'], None))
    @patch('core.services.jfrog_discovery.get_repositories_rest')
    @patch('core.services.jfrog_discovery.get_bearer_token', return_value='basic-token')
    def test_only_new_helm_charts_are_activated_when_restricted(self, _token, get_repo_keys, _catalog, get_repo_images):
        get_repo_keys.side_effect = lambda _url, _token, package_type: (
            [('docker-hub', 'https://jfrog.example.test/artifactory/docker-hub')] if package_type == 'docker'
            else [('helm-stable', 'https://jfrog.example.test/artifactory/helm-stable')]
        )
        get_repo_images.return_value = [
            ('helm-stable/new-chart', 'https://jfrog.example.test/artifactory/helm-stable/new-chart', 'helm', 'helm-stable'),
        ]
        Repository.objects.create(
            name='docker-hub/kept/base', url='https://jfrog.example.test/artifactory/docker-hub/kept/base',
            repo_key='docker-hub', repository_type='docker', container_registry=self.registry, status=True,
        )

        sync_jfrog_registry_repositories(self.registry, activate_new=True, activate_new_package_types=['helm'])

        status = dict(Repository.objects.values_list('name', 'status'))
        self.assertTrue(status['helm-stable/new-chart'])
        self.assertFalse(status['docker-hub/vendor/old-toolset'])
        self.assertTrue(status['docker-hub/kept/base'])  # existing choice untouched

    @patch('core.tasks.sync_single_jfrog_registry.apply_async')
    def test_only_tracked_keys_passes_the_keys_hitrack_already_tracks(self, apply_async):
        apply_async.return_value = type('AsyncResult', (), {'id': 'task-1'})()
        for name, key in (('helm-stable/a', 'helm-stable'), ('helm-stable/b', 'helm-stable'),
                          ('docker-hub/base', 'docker-hub')):
            Repository.objects.create(name=name, url=f'https://x/{name}', repo_key=key,
                                      container_registry=self.registry, status=True)

        sync_jfrog_repositories.run(only_tracked_keys=True)

        self.assertEqual(apply_async.call_args.kwargs['kwargs']['repo_keys'], ['docker-hub', 'helm-stable'])
        self.assertTrue(apply_async.call_args.kwargs['kwargs']['activate_new'])

    @patch('core.tasks.sync_single_jfrog_registry.apply_async')
    def test_registry_without_tracked_keys_is_skipped_not_fully_walked(self, apply_async):
        result = sync_jfrog_repositories.run(only_tracked_keys=True)

        apply_async.assert_not_called()
        self.assertEqual(result['registries'][0]['status'], 'skipped')
