from types import SimpleNamespace
from unittest.mock import patch

from django.test import SimpleTestCase, TestCase

from core.models import ContainerRegistry, Repository
from core.tasks import _select_tags_for_scan, periodic_repository_scan


class RepositoryTagSelectionTests(SimpleTestCase):
    def test_legacy_latest_only_behavior_is_preserved(self):
        selected = _select_tags_for_scan(
            ['29.2', '28.3', 'latest'],
            selection_mode='latest_only',
        )

        self.assertEqual(selected, ['latest'])

    def test_selects_latest_version_from_each_major_line(self):
        selected = _select_tags_for_scan(
            ['28.1', '28.2', '29.1', '29.2', '28.3'],
            selection_mode='latest_per_release_line',
            release_line_depth=1,
            release_lines_limit=2,
        )

        self.assertEqual(selected, ['29.2', '28.3'])

    def test_major_minor_lines_detect_patch_backports(self):
        selected = _select_tags_for_scan(
            ['28.1', '28.1.2', '28.2', '29.1', '29.2'],
            selection_mode='latest_per_release_line',
            release_line_depth=2,
            release_lines_limit=4,
        )

        self.assertEqual(selected, ['29.2', '29.1', '28.2', '28.1.2'])

    def test_prereleases_are_optional_and_latest_alias_is_separate(self):
        stable_only = _select_tags_for_scan(
            ['29.2-rc1', '29.1', '28.3', 'latest'],
            selection_mode='latest_per_release_line',
            release_line_depth=1,
            release_lines_limit=2,
            include_prerelease=False,
            scan_latest_alias=True,
        )
        with_prerelease = _select_tags_for_scan(
            ['29.2-rc1', '29.1', '28.3'],
            selection_mode='latest_per_release_line',
            release_line_depth=1,
            release_lines_limit=2,
            include_prerelease=True,
        )

        self.assertEqual(stable_only, ['29.1', '28.3', 'latest'])
        self.assertEqual(with_prerelease, ['29.2-rc1', '28.3'])


class PeriodicRepositoryScanPolicyTests(TestCase):
    def setUp(self):
        registry = ContainerRegistry.objects.create(
            name='registry',
            provider='acr',
            api_url='https://registry.example.com',
        )
        self.repository = Repository.objects.create(
            name='example/service',
            url='registry.example.com/example/service',
            status=True,
            container_registry=registry,
        )

    @patch('core.tasks.scan_repository_tags.apply_async')
    def test_no_periodic_kwargs_preserve_legacy_latest_only_call(self, apply_async):
        apply_async.return_value = SimpleNamespace(id='legacy-task')

        periodic_repository_scan.run()

        apply_async.assert_called_once_with(
            args=[str(self.repository.uuid)],
            kwargs={'latest_only': True, 'process_existing': True},
        )

    @patch('core.tasks.scan_repository_tags.apply_async')
    def test_release_line_policy_is_forwarded_to_repository_scan(self, apply_async):
        apply_async.return_value = SimpleNamespace(id='release-line-task')

        periodic_repository_scan.run(
            selection_mode='latest_per_release_line',
            release_line_depth=2,
            release_lines_limit=5,
            include_prerelease=False,
            scan_latest_alias=True,
            tag_candidates_limit=750,
            process_existing=False,
        )

        apply_async.assert_called_once_with(
            args=[str(self.repository.uuid)],
            kwargs={
                'latest_only': True,
                'process_existing': False,
                'selection_mode': 'latest_per_release_line',
                'release_line_depth': 2,
                'release_lines_limit': 5,
                'include_prerelease': False,
                'scan_latest_alias': True,
                'tag_candidates_limit': 750,
            },
        )


class HelmSemverPrereleaseSelectionTests(SimpleTestCase):
    """Helm chart versions are SemVer: any -suffix is a pre-release (branch/CI build)."""

    POLICY = {
        'selection_mode': 'latest_per_release_line',
        'release_line_depth': 2,
        'release_lines_limit': 2,
        'include_prerelease': False,
    }

    def test_branch_and_coverage_builds_are_not_picked_as_releases(self):
        # Real version lists from the unified Helm repository.
        marketplace = ['11.2.3900-FEAT-1974', '11.2.3890-dev-43f3d', '11.2.3850', '11.1.3823']
        branding = ['21.31.22-coverage', '21.31.21', '21.30.45']
        oss = ['21.31.30', '21.31.29-coverage', '21.31.29', '21.30.32']

        self.assertEqual(
            _select_tags_for_scan(marketplace, semver_prereleases=True, **self.POLICY),
            ['11.2.3850', '11.1.3823'],
        )
        self.assertEqual(
            _select_tags_for_scan(branding, semver_prereleases=True, **self.POLICY),
            ['21.31.21', '21.30.45'],
        )
        self.assertEqual(
            _select_tags_for_scan(oss, semver_prereleases=True, **self.POLICY),
            ['21.31.30', '21.30.32'],
        )

    def test_build_metadata_is_a_release_and_prereleases_can_be_opted_in(self):
        self.assertEqual(
            _select_tags_for_scan(['5.6.20+build.7', '5.6.19'], semver_prereleases=True, **self.POLICY),
            ['5.6.20+build.7'],
        )
        policy = dict(self.POLICY, include_prerelease=True)
        self.assertEqual(
            _select_tags_for_scan(['21.31.22-coverage', '21.31.21'], semver_prereleases=True, **policy),
            ['21.31.22-coverage'],
        )

    def test_snapshot_only_chart_still_falls_back_to_its_latest_tag(self):
        self.assertEqual(
            _select_tags_for_scan(['1.0.65-SNAPSHOT'], semver_prereleases=True, **self.POLICY),
            ['1.0.65-SNAPSHOT'],
        )

    def test_container_variant_tags_are_unaffected_without_the_semver_flag(self):
        # Docker tags are not SemVer: '-slim' is a variant of a release, and the
        # semver rule is only enabled for Helm chart versions.
        tags = ['17.2-slim', '16.6-slim', '16.5-slim']
        self.assertEqual(_select_tags_for_scan(tags, **self.POLICY), ['17.2-slim', '16.6-slim'])
        self.assertEqual(
            _select_tags_for_scan(tags, semver_prereleases=True, **self.POLICY),
            ['17.2-slim'],  # strict SemVer would treat every variant as pre-release
        )


class ContainerVariantTagSelectionTests(SimpleTestCase):
    """Variant suffixes are not pre-release labels ('-alpine' is not 'a'/alpha)."""

    POLICY = {
        'selection_mode': 'latest_per_release_line',
        'release_line_depth': 2,
        'release_lines_limit': 2,
        'include_prerelease': False,
    }

    def test_alpine_and_bookworm_variants_select_one_tag_per_release_line(self):
        self.assertEqual(
            _select_tags_for_scan(['17.2-alpine', '16.6-alpine', '16.5-alpine'], **self.POLICY),
            ['17.2-alpine', '16.6-alpine'],
        )
        self.assertEqual(
            _select_tags_for_scan(['3.12-slim-bookworm', '3.11-bookworm', '3.11.9-bookworm'], **self.POLICY),
            ['3.12-slim-bookworm', '3.11.9-bookworm'],
        )

    def test_real_prerelease_labels_are_still_detected(self):
        tags = ['2.1-rc1', '2.1-beta2-alpine', '2.0.4-alpha.3', '2.0.3', '1.9-preview1', '1.9.8']
        self.assertEqual(_select_tags_for_scan(tags, **self.POLICY), ['2.0.3', '1.9.8'])


class RepositoryTagDatabaseOrderingTests(TestCase):
    def test_version_order_handles_numeric_parts_suffixes_and_stable_ties(self):
        from core.models import RepositoryTag
        from core.views import _apply_repository_tag_ordering

        repository = Repository.objects.create(name='example', url='https://registry.example.test/example')
        tags = ['1.2.10', '1.2.9', '1.2.9-rc2', '2026-11-3', 'latest', 'v4', '1.2.9']
        RepositoryTag.objects.bulk_create([
            RepositoryTag(repository=repository, tag=tag, image_path=str(index))
            for index, tag in enumerate(tags)
        ])
        ordered = _apply_repository_tag_ordering(repository.tags.all(), '-tag')
        self.assertEqual(list(ordered.values_list('tag', flat=True)), [
            '2026-11-3', '1.2.10', '1.2.9-rc2', '1.2.9', '1.2.9', 'v4', 'latest',
        ])
        self.assertEqual(
            list(_apply_repository_tag_ordering(repository.tags.all(), 'tag').values_list('pk', flat=True)),
            list(reversed(list(ordered.values_list('pk', flat=True)))),
        )
