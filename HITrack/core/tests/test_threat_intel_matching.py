"""Threat-intel matching: aliases, cluster images, malicious packages, targeted re-match."""
from datetime import datetime, timedelta, timezone as dt_timezone
from unittest.mock import patch

from django.test import TestCase

from core.models import (
    Cluster,
    ClusterImage,
    Component,
    ComponentVersion,
    ComponentVersionVulnerability,
    Image,
    Repository,
    RepositoryTag,
    Vulnerability,
    VulnerabilityAlias,
)
from core.services.threat_intel_index import alias_pairs, grype_db_built, record_vulnerability_aliases
from core.services.threat_intel_rematch import plan_threat_intel_rematch
from core.utils.advisory_packages import PackageSpec, osv_affected_versions, parse_advisory_packages
from core.utils.threat_intel import _refresh_summary_hitrack_presence
from core.tests.report_storage import TempMediaMixin, attach_reports

UTC = dt_timezone.utc


def _image(name, *, tag=None, cluster=None, built=None):
    image = attach_reports(
        Image.objects.create(name=name, artifact_reference=name, scan_status='success', grype_db_built=built),
        sbom={'artifacts': [{}]}, grype={'matches': []},
    )
    if tag:
        image.repository_tags.add(tag)
    if cluster:
        ClusterImage.objects.create(cluster=cluster, image=image, source_reference=name)
    return image


def _package(name, version, purl_type, images, purl=None):
    identity = f'pkg:{purl_type}/{name}'
    component = Component.objects.create(name=name, type=purl_type, identity=identity)
    component_version = ComponentVersion.objects.create(
        component=component, version=version, purl=purl or f'{identity}@{version}',
    )
    component_version.images.add(*images)
    return component_version


def _summary(kev=(), supply_chain=()):
    return {
        'period_start': '2026-11-23', 'period_end': '2026-11-24', 'generated_at': None,
        'observed_this_week': {'count': 0, 'entries': []},
        'kev_added_this_week': {'count': len(kev), 'entries': list(kev)},
        'supply_chain_this_week': {'count': len(supply_chain), 'entries': list(supply_chain)},
    }


class GrypeIndexTests(TempMediaMixin, TestCase):
    def test_aliases_and_db_build_time_come_from_grype_output(self):
        matches = [
            {'vulnerability': {'id': 'GHSA-aaaa-bbbb-cccc'}, 'relatedVulnerabilities': [{'id': 'CVE-2026-1'}]},
            {'vulnerability': {'id': 'CVE-2026-2'}, 'relatedVulnerabilities': [{'id': 'CVE-2026-2'}]},
        ]
        self.assertEqual(alias_pairs(matches), {('GHSA-aaaa-bbbb-cccc', 'CVE-2026-1')})
        Vulnerability.objects.create(vulnerability_id='GHSA-aaaa-bbbb-cccc', severity='HIGH')
        record_vulnerability_aliases(matches)
        record_vulnerability_aliases(matches)  # idempotent
        self.assertEqual(list(VulnerabilityAlias.objects.values_list('alias', flat=True)), ['CVE-2026-1'])
        self.assertEqual(
            grype_db_built({'descriptor': {'db': {'status': {'built': '2026-04-09T06:44:43Z'}}}}),
            datetime(2026, 4, 9, 6, 44, 43, tzinfo=UTC),
        )


class BackfillTests(TempMediaMixin, TestCase):
    def test_backfill_reads_aliases_and_db_build_time_from_stored_results(self):
        from core.tasks import backfill_threat_intel_index

        Vulnerability.objects.create(vulnerability_id='GHSA-aaaa-bbbb-cccc', severity='HIGH')
        image = attach_reports(Image.objects.create(name='reg/app:1', scan_status='success'), grype={
            'descriptor': {'db': {'status': {'built': '2026-04-09T06:44:43Z'}}},
            'matches': [
                {'vulnerability': {'id': 'GHSA-aaaa-bbbb-cccc', 'description': 'x' * 100},
                 'relatedVulnerabilities': [{'id': 'CVE-2026-1', 'description': 'y'}]},
                {'vulnerability': {'id': 'CVE-2026-3'}},
            ],
        })
        attach_reports(Image.objects.create(name='reg/empty:1', scan_status='success'), grype={'matches': []})

        result = backfill_threat_intel_index()

        self.assertEqual(result['images_processed'], 2)
        image.refresh_from_db()
        self.assertEqual(image.grype_db_built, datetime(2026, 4, 9, 6, 44, 43, tzinfo=UTC))
        self.assertEqual(list(VulnerabilityAlias.objects.values_list('alias', flat=True)), ['CVE-2026-1'])


class PresenceMatchingTests(TempMediaMixin, TestCase):
    def setUp(self):
        chart = Repository.objects.create(name='helm/app', url='https://x/helm/app', repository_type='helm', status=True)
        self.tag = RepositoryTag.objects.create(repository=chart, tag='1.0.0', processing_status='success')
        self.cluster = Cluster.objects.create(name='onprem')

    def _vulnerable(self, vulnerability_id, image, alias=None):
        vulnerability = Vulnerability.objects.create(vulnerability_id=vulnerability_id, severity='HIGH')
        if alias:
            VulnerabilityAlias.objects.create(vulnerability=vulnerability, alias=alias)
        component_version = _package(f'pkg-{vulnerability_id.lower()}', '1.0', 'pypi', [image])
        ComponentVersionVulnerability.objects.create(component_version=component_version, vulnerability=vulnerability)
        return vulnerability

    def test_kev_cve_matches_a_finding_reported_under_its_github_advisory(self):
        ghsa = self._vulnerable('GHSA-wxxx-gvqv-xp7p', _image('reg/litellm:1', tag=self.tag), alias='CVE-2026-40217')
        entry = _refresh_summary_hitrack_presence(_summary(kev=[{'vulnerability_id': 'CVE-2026-40217'}]))[
            'kev_added_this_week']['entries'][0]
        self.assertEqual(entry['match_status'], 'confirmed_present')
        self.assertEqual(entry['matched_vulnerability_id'], ghsa.vulnerability_id)
        self.assertEqual(entry['matched_by'], 'CVE ID (alias)')

    def test_images_known_only_from_a_cluster_inventory_count_as_present(self):
        self._vulnerable('CVE-2026-9', _image('reg/onprem:2', cluster=self.cluster))
        self._vulnerable('CVE-2026-10', _image('reg/orphan:3'))
        kev = _refresh_summary_hitrack_presence(_summary(kev=[
            {'vulnerability_id': 'CVE-2026-9'}, {'vulnerability_id': 'CVE-2026-10'},
        ]))['kev_added_this_week']
        statuses = {entry['vulnerability_id']: entry['match_status'] for entry in kev['entries']}
        self.assertEqual(statuses, {'CVE-2026-9': 'confirmed_present', 'CVE-2026-10': 'historical'})
        self.assertEqual(kev['currently_present_count'], 1)


    def test_distro_advisory_id_matches_its_wrapped_cve(self):
        self._vulnerable('CVE-2026-129975', _image('reg/mail:1', tag=self.tag))
        entry = _refresh_summary_hitrack_presence(_summary(supply_chain=[{
            'advisory_id': 'ALPINE-CVE-2026-129975', 'osv_id': 'ALPINE-CVE-2026-129975', 'type': 'reviewed',
            'ecosystem': 'Alpine', 'packages': ['Alpine:v3.24/gpgme'], 'aliases': ['ALPINE-CVE-2026-129975'],
        }]))['supply_chain_this_week']['entries'][0]
        self.assertEqual(entry['match_status'], 'confirmed_present')
        self.assertEqual(entry['matched_by'], 'CVE in advisory ID')

    def test_vendor_rebuild_advisory_is_not_matched_by_its_upstream_cve(self):
        self._vulnerable('CVE-2026-71200', _image('reg/kdc:1', tag=self.tag))
        entry = _refresh_summary_hitrack_presence(_summary(supply_chain=[{
            'advisory_id': 'ROOT-OS-DEBIAN-12-CVE-2026-71200', 'osv_id': 'ROOT-OS-DEBIAN-12-CVE-2026-71200',
            'type': 'reviewed', 'ecosystem': 'Root', 'packages': ['Root:Debian:12/krb5'],
            'aliases': ['ROOT-OS-DEBIAN-12-CVE-2026-71200'],
        }]))['supply_chain_this_week']['entries'][0]
        self.assertEqual(entry['match_status'], 'not_confirmed')


class MaliciousPackageTests(TempMediaMixin, TestCase):
    def setUp(self):
        chart = Repository.objects.create(name='helm/web', url='https://x/helm/web', repository_type='helm', status=True)
        tag = RepositoryTag.objects.create(repository=chart, tag='2.0.0', processing_status='success')
        self.image = _image('reg/web:2', tag=tag)
        _package('evil-helper', '1.0.0', 'npm', [self.image])

    def _entry(self, packages=('npm/evil-helper',)):
        return {'advisory_id': 'MAL-2026-1', 'osv_id': 'MAL-2026-1', 'type': 'malware',
                'ecosystem': 'npm', 'packages': list(packages)}

    def _status(self, osv_record, entry=None):
        with patch('core.utils.threat_intel.VulnerabilityDataCollector') as collector:
            collector.return_value.get_osv_details.return_value = osv_record
            bucket = _refresh_summary_hitrack_presence(_summary(supply_chain=[entry or self._entry()]))[
                'supply_chain_this_week']
        return bucket['entries'][0], bucket

    def test_installed_affected_version_is_confirmed(self):
        entry, bucket = self._status({'affected': [
            {'package': {'ecosystem': 'npm', 'name': 'evil-helper'}, 'versions': ['1.0.0']},
        ]})
        self.assertEqual(entry['match_status'], 'confirmed_present')
        self.assertEqual(entry['matched_identifier'], 'evil-helper@1.0.0')
        self.assertEqual(entry['hitrack_match']['images'], ['reg/web:2'])
        self.assertEqual(bucket['currently_present_count'], 1)

    def test_installed_name_with_unlisted_version_is_flagged_for_review(self):
        entry, bucket = self._status({'affected': [
            {'package': {'ecosystem': 'npm', 'name': 'evil-helper'}, 'versions': ['9.9.9']},
        ]})
        self.assertEqual(entry['match_status'], 'package_present')
        self.assertFalse(entry['currently_present'])
        self.assertEqual(bucket['relevant_in_hitrack_count'], 1)

    def test_same_name_in_another_ecosystem_does_not_match(self):
        entry, _ = self._status(None, self._entry(packages=('PyPI/evil-helper',)))
        self.assertEqual(entry['match_status'], 'not_confirmed')


class AdvisoryPackageParsingTests(TempMediaMixin, TestCase):
    def test_labels_from_osv_and_github(self):
        specs = parse_advisory_packages({'ecosystem': 'npm', 'packages': [
            '@scope/pkg', 'npm/@scope/pkg', 'Maven/org.example:lib', 'Root:Debian:13/glibc', 'Debian:12/openssh',
        ]})
        self.assertEqual(specs, [
            PackageSpec('npm', '@scope/pkg'),
            PackageSpec('maven', 'lib', 'org.example'),
            PackageSpec('deb', 'openssh'),
        ])

    def test_vendor_rebuild_ecosystems_name_no_packages(self):
        self.assertEqual(parse_advisory_packages(
            {'ecosystem': 'Root', 'packages': ['Root:Debian:12/krb5', 'Root:Debian:12/rootio-krb5']}), [])

    def test_osv_ranges_open_from_zero_affect_every_version(self):
        record = {'affected': [{'package': {'name': 'x'}, 'ranges': [{'events': [{'introduced': '0'}]}]}]}
        self.assertEqual(osv_affected_versions(record, PackageSpec('npm', 'x')), (set(), True))


class RematchPlanTests(TempMediaMixin, TestCase):
    def setUp(self):
        chart = Repository.objects.create(name='helm/ai', url='https://x/helm/ai', repository_type='helm', status=True)
        self.tag = RepositoryTag.objects.create(repository=chart, tag='3.0.0', processing_status='success')
        april = datetime(2026, 4, 9, tzinfo=UTC)
        self.stale = _image('reg/litellm:old', tag=self.tag, built=april)
        self.fresh = _image('reg/litellm:new', tag=self.tag, built=datetime(2026, 11, 23, tzinfo=UTC))
        self.unbuilt = _image('reg/litellm:legacy', tag=self.tag)
        self.not_current = _image('reg/litellm:gone', built=april)
        _package('litellm', '1.82.3', 'pypi', [self.stale, self.fresh, self.unbuilt, self.not_current])
        self.debian = _image('reg/sshd:1', tag=self.tag, built=april)
        _package('openssh-client', '1:10.0p1-7', 'deb', [self.debian],
                 purl='pkg:deb/debian/openssh-client@1:10.0p1-7?arch=amd64&upstream=openssh&distro=debian-13')
        self.lookup = {'CVE-2026-40217': {'airflow-3', 'litellm'}, 'CVE-2026-123158': {'openssh'}}

    def _plan(self, summary, db_built=None):
        return plan_threat_intel_rematch(
            summary, package_lookup=lambda identifier: self.lookup.get(identifier, set()), db_built=db_built,
        )

    def test_images_without_a_stored_sbom_are_not_candidates(self):
        no_sbom = Image.objects.create(name='reg/litellm:unscanned', artifact_reference='reg/litellm:unscanned',
                                       scan_status='success')
        no_sbom.repository_tags.add(self.tag)
        ComponentVersion.objects.get(component__name='litellm').images.add(no_sbom)
        summary = _summary(kev=[{'vulnerability_id': 'CVE-2026-40217', 'product': 'LiteLLM', 'date_added': '2026-11-18'}])
        image_ids, _ = self._plan(summary)
        self.assertIn(self.stale.pk, image_ids)
        self.assertNotIn(no_sbom.pk, image_ids)

    def test_only_current_images_older_than_the_advisory_are_selected(self):
        summary = _summary(kev=[
            {'vulnerability_id': 'CVE-2026-40217', 'product': 'LiteLLM', 'date_added': '2026-11-18'},
            {'vulnerability_id': 'CVE-2026-123158', 'product': 'OpenSSH', 'date_added': '2026-11-20'},
            {'vulnerability_id': 'CVE-2026-1', 'product': 'Router OS', 'date_added': '2026-11-20',
             'currently_present': True},
        ])
        image_ids, per_target = self._plan(summary)
        self.assertEqual(set(image_ids), {self.stale.pk, self.unbuilt.pk, self.debian.pk})
        self.assertEqual(image_ids[0], self.unbuilt.pk, 'never-indexed images go first')
        self.assertEqual([item['target'] for item in per_target], ['CVE-2026-40217', 'CVE-2026-123158'])

    def test_supply_chain_packages_are_targeted_but_malware_is_not(self):
        summary = _summary(supply_chain=[
            {'advisory_id': 'GHSA-1', 'type': 'reviewed', 'ecosystem': 'PyPI', 'packages': ['PyPI/litellm'],
             'published_at': '2026-11-19T10:00:00Z'},
            {'advisory_id': 'MAL-1', 'type': 'malware', 'ecosystem': 'npm', 'packages': ['npm/openssh-client'],
             'published_at': '2026-11-19T10:00:00Z'},
        ])
        image_ids, _ = self._plan(summary)
        self.assertEqual(set(image_ids), {self.stale.pk, self.unbuilt.pk})

    def test_vendor_rebuild_advisories_do_not_select_upstream_package_images(self):
        summary = _summary(supply_chain=[{
            'advisory_id': 'ROOT-OS-DEBIAN-13-CVE-2026-84243', 'type': 'reviewed', 'ecosystem': 'Root',
            'packages': ['Root:Debian:13/openssh', 'Root:Debian:13/rootio-openssh'],
            'published_at': '2026-11-19T10:00:00Z',
        }])
        image_ids, _ = self._plan(summary)
        self.assertEqual(image_ids, [])

    def test_images_already_on_the_newest_db_are_skipped(self):
        summary = _summary(kev=[{'vulnerability_id': 'CVE-2026-40217', 'date_added': '2026-11-24'}])
        image_ids, _ = self._plan(summary, db_built=datetime(2026, 11, 23, tzinfo=UTC))
        self.assertNotIn(self.fresh.pk, image_ids)
        image_ids, _ = self._plan(summary, db_built=datetime(2026, 11, 24, 6, tzinfo=UTC))
        self.assertIn(self.fresh.pk, image_ids)


class RematchTaskTests(TempMediaMixin, TestCase):
    @patch('core.tasks.scan_image_with_grype.apply_async')
    @patch('core.services.threat_intel_rematch.prepare_grype_db', return_value=None)
    def test_task_schedules_grype_rematches(self, _prepare, apply_async):
        from core.tasks import rematch_images_for_threat_intel

        chart = Repository.objects.create(name='helm/ai', url='https://x/helm/ai', repository_type='helm', status=True)
        tag = RepositoryTag.objects.create(repository=chart, tag='3.0.0', processing_status='success')
        image = _image('reg/litellm:old', tag=tag, built=datetime(2026, 4, 9, tzinfo=UTC))
        _package('litellm', '1.82.3', 'pypi', [image])
        summary = _summary(supply_chain=[{
            'advisory_id': 'GHSA-1', 'type': 'reviewed', 'ecosystem': 'PyPI', 'packages': ['PyPI/litellm'],
            'published_at': (datetime.now(UTC) - timedelta(days=1)).isoformat(),
        }])
        with patch('core.utils.threat_intel.get_dashboard_weekly_threat_intel', return_value=summary):
            result = rematch_images_for_threat_intel()
        self.assertEqual(result['images_scheduled'], 1)
        self.assertEqual(apply_async.call_args.kwargs['args'], [str(image.pk)])
