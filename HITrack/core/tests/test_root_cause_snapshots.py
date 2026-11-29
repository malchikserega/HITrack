import datetime
from collections import defaultdict
from unittest.mock import patch

from django.db.models import Count, Q
from django.test import TestCase
from django.utils import timezone

from core.models import (
    BaseLineageRootCauseAnalyticsSnapshot,
    BaseLineageRootCauseAnalyticsSnapshotRow,
    Component,
    ComponentVersion,
    ComponentVersionVulnerability,
    Image,
    Release,
    Repository,
    RepositoryTag,
    RepositoryTagRelease,
    SharedRootCauseAnalyticsSnapshot,
    SharedRootCauseAnalyticsSnapshotRow,
    Vulnerability,
    VulnerabilityDetails,
)
from core.utils.analytics import (
    build_shared_root_cause_queryset,
    build_shared_root_cause_snapshot_rows,
    save_base_lineage_root_cause_analytics_snapshot,
    save_shared_root_cause_analytics_snapshot,
    serialize_shared_root_cause_summary_rows,
)


def legacy_preview_maps(component_version_uuids):
    """Reference copy of the removed _build_shared_root_cause_preview_maps_for_ids."""
    repository_rows = Repository.objects.filter(
        tags__images__component_versions__uuid__in=component_version_uuids,
        tags__images__scan_status='success',
    ).values(
        'tags__images__component_versions__uuid', 'uuid', 'name',
    ).annotate(
        affected_images_count=Count('tags__images', filter=Q(tags__images__scan_status='success'), distinct=True),
        affected_tags_count=Count('tags', filter=Q(tags__images__scan_status='success'), distinct=True),
    ).order_by('tags__images__component_versions__uuid', '-affected_images_count', 'name')

    repositories = defaultdict(list)
    for row in repository_rows:
        previews = repositories[str(row['tags__images__component_versions__uuid'])]
        if len(previews) < 5:
            previews.append({
                'repository_uuid': str(row['uuid']),
                'repository_name': row['name'],
                'affected_images_count': row['affected_images_count'] or 0,
                'affected_tags_count': row['affected_tags_count'] or 0,
            })

    rank = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'UNKNOWN': 0}
    grouped = defaultdict(list)
    for row in ComponentVersionVulnerability.objects.filter(
        component_version__uuid__in=component_version_uuids,
    ).values(
        'component_version__uuid', 'vulnerability__uuid', 'vulnerability__vulnerability_id',
        'vulnerability__severity', 'vulnerability__epss',
        'vulnerability__details__cisa_kev_known_exploited', 'vulnerability__details__exploit_available',
        'fix_status',
    ):
        grouped[str(row['component_version__uuid'])].append(row)
    vulnerabilities = {}
    for cv_uuid, rows in grouped.items():
        rows.sort(key=lambda r: (
            -rank.get((r['vulnerability__severity'] or 'UNKNOWN').upper(), 0),
            -(r['vulnerability__epss'] or 0.0),
            r['vulnerability__vulnerability_id'] or '',
        ))
        vulnerabilities[cv_uuid] = [
            {
                'uuid': str(r['vulnerability__uuid']),
                'vulnerability_id': r['vulnerability__vulnerability_id'],
                'severity': r['vulnerability__severity'] or 'UNKNOWN',
                'epss': round(float(r['vulnerability__epss'] or 0.0), 3),
                'cisa_kev': bool(r['vulnerability__details__cisa_kev_known_exploited']),
                'exploit_available': bool(r['vulnerability__details__exploit_available']),
                'fix_status': r['fix_status'],
            }
            for r in rows[:5]
        ]
    return repositories, vulnerabilities


def legacy_rows():
    rows = serialize_shared_root_cause_summary_rows(list(build_shared_root_cause_queryset()))
    repositories, vulnerabilities = legacy_preview_maps([row['uuid'] for row in rows])
    for row in rows:
        row['repositories_preview'] = repositories.get(row['uuid'], [])
        row['vulnerabilities_preview'] = vulnerabilities.get(row['uuid'], [])
    return {row['uuid']: row for row in rows}


class SharedRootCauseFixture:
    """A small estate exercising every branch the shared snapshot counts."""

    @classmethod
    def build(cls):
        base = timezone.now() - datetime.timedelta(days=3)
        releases = [Release.objects.create(name=f'release-{i}') for i in range(3)]

        repositories, tags = [], []
        for r in range(7):
            # Two repositories share a name prefix so ordering ties break on name.
            repository = Repository.objects.create(name=f'repo-{r % 6}-{r}', url=f'example/repo-{r}')
            repositories.append(repository)
            for t in range(2):
                tag = RepositoryTag.objects.create(repository=repository, tag=f'1.{t}')
                tags.append(tag)
                if (r + t) % 3 == 0:
                    RepositoryTagRelease.objects.create(repository_tag=tag, release=releases[(r + t) % 3])

        images = []
        for i in range(16):
            image = Image.objects.create(name=f'img-{i}', scan_status='success' if i % 7 else 'error')
            images.append(image)
            if i == 15:
                continue  # scanned but untagged: must not count as affected
            image.repository_tags.add(tags[i % len(tags)])
            if i % 4 == 0:
                image.repository_tags.add(tags[(i + 5) % len(tags)])
        for i, image in enumerate(images):
            Image.objects.filter(pk=image.pk).update(updated_at=base + datetime.timedelta(hours=i))

        severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'HIGH', 'CRITICAL']
        # 'fixed' falls in no fixability bucket, which both implementations must agree on.
        fix_statuses = ['available', 'not_in_repo', 'not_fixed', 'wont_fix', 'unknown', 'version_unknown', 'fixed']
        vulnerabilities = []
        for v in range(14):
            vulnerability = Vulnerability.objects.create(
                vulnerability_id=f'CVE-2026-{1000 + v}',
                severity=severities[v % len(severities)],
                epss=(v % 5) / 10,
            )
            vulnerabilities.append(vulnerability)
            if v % 3 != 2:
                VulnerabilityDetails.objects.create(
                    vulnerability=vulnerability,
                    cisa_kev_known_exploited=v % 4 == 0,
                    exploit_available=v % 3 == 0,
                    cisa_kev_ransomware_use='Known' if v % 5 == 0 else 'Unknown',
                )

        component_versions = []
        for c in range(6):
            component = Component.objects.create(name=f'pkg-{c}', type='rpm' if c % 2 else 'python', identity=f'pkg-{c}')
            for ver in range(2):
                component_versions.append(ComponentVersion.objects.create(
                    component=component, version=f'{c}.{ver}', purl=f'pkg:x/pkg-{c}@{c}.{ver}',
                    latest_version=f'{c}.9' if ver else None,
                ))

        for index, cv in enumerate(component_versions):
            if index == 11:
                continue  # vulnerable package in no image at all
            linked = [images[(index * 3 + k) % len(images)] for k in range(1 + index % 9)]
            cv.images.add(*linked)
        component_versions[10].images.set([images[1], images[7], images[15]])  # one active, one errored, one untagged

        for index, cv in enumerate(component_versions):
            if index == 9:
                continue  # in images but not vulnerable: must be excluded
            for k in range(1 + (index * 2) % 8):
                ComponentVersionVulnerability.objects.create(
                    component_version=cv,
                    vulnerability=vulnerabilities[(index + k * 3) % len(vulnerabilities)],
                    fix_status=fix_statuses[(index + k) % len(fix_statuses)],
                )
        return component_versions


class SharedRootCauseSnapshotParityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.component_versions = SharedRootCauseFixture.build()

    def test_rows_match_the_aggregate_query(self):
        expected = legacy_rows()
        actual = {row['uuid']: row for row in build_shared_root_cause_snapshot_rows()}

        self.assertGreater(len(expected), 5)
        self.assertEqual(set(actual), set(expected))
        for uuid, expected_row in expected.items():
            actual_row = dict(actual[uuid])
            expected_row = dict(expected_row)
            self.assertAlmostEqual(actual_row.pop('weighted_risk_score'), expected_row.pop('weighted_risk_score'), places=6, msg=uuid)
            self.assertEqual(actual_row, expected_row, msg=uuid)

    def test_excludes_unscanned_untagged_and_non_vulnerable(self):
        actual = {row['uuid']: row for row in build_shared_root_cause_snapshot_rows()}
        self.assertNotIn(str(self.component_versions[9].uuid), actual)
        self.assertNotIn(str(self.component_versions[11].uuid), actual)
        self.assertEqual(actual[str(self.component_versions[10].uuid)]['affected_images_count'], 1)

    def test_snapshot_reads_each_table_once(self):
        with self.assertNumQueries(8):
            build_shared_root_cause_snapshot_rows()


class RescanningImagesTests(TestCase):
    """A snapshot taken during a bulk rescan must match one taken before it."""

    @classmethod
    def setUpTestData(cls):
        SharedRootCauseFixture.build()

    def snapshot_state(self):
        shared = {row['uuid']: row for row in build_shared_root_cause_snapshot_rows()}
        lineage = {
            row.lineage_label: (
                row.affected_images_count, row.affected_tags_count, row.vulnerabilities_count,
                row.repositories_preview, row.components_preview,
            )
            for row in save_base_lineage_root_cause_analytics_snapshot().rows.all()
        }
        return shared, lineage

    def test_rescanning_images_keep_their_last_results(self):
        before = self.snapshot_state()
        scanned = list(Image.objects.filter(scan_status='success').order_by('name'))
        # QuerySet.update leaves updated_at alone, as the scan pipeline's latest_seen_at expects.
        Image.objects.filter(pk__in=[image.pk for image in scanned[::2]]).update(scan_status='in_process')
        Image.objects.filter(pk__in=[image.pk for image in scanned[1::4]]).update(scan_status='pending')

        self.assertEqual(self.snapshot_state(), before)

    def test_images_on_their_first_scan_are_excluded(self):
        before = self.snapshot_state()
        newcomer = Image.objects.create(name='first-scan', scan_status='in_process')
        newcomer.repository_tags.add(RepositoryTag.objects.order_by('repository__name', 'tag').first())

        self.assertEqual(self.snapshot_state(), before)


class SharedRootCauseSerializerTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        SharedRootCauseFixture.build()

    def test_snapshot_rows_expose_the_component_version_uuid(self):
        from core.serializers import SharedRootCauseSerializer

        snapshot = save_shared_root_cause_analytics_snapshot()
        rows = list(snapshot.rows.all())
        data = SharedRootCauseSerializer(rows, many=True).data

        self.assertEqual(
            [item['uuid'] for item in data],
            [str(row.component_version_uuid) for row in rows],
        )
        self.assertEqual(ComponentVersion.objects.filter(uuid__in=[item['uuid'] for item in data]).count(), len(rows))

    def test_live_rows_keep_their_uuid(self):
        from core.serializers import SharedRootCauseSerializer

        rows = serialize_shared_root_cause_summary_rows(list(build_shared_root_cause_queryset()))
        data = SharedRootCauseSerializer(rows, many=True).data
        self.assertEqual([item['uuid'] for item in data], [row['uuid'] for row in rows])


class SnapshotSwapTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        SharedRootCauseFixture.build()

    def test_shared_snapshot_is_replaced_in_place(self):
        save_shared_root_cause_analytics_snapshot()
        first = SharedRootCauseAnalyticsSnapshot.objects.get()
        self.assertEqual(first.rows.count(), first.total_items)
        self.assertGreater(first.total_items, 0)

        save_shared_root_cause_analytics_snapshot()
        second = SharedRootCauseAnalyticsSnapshot.objects.get()
        self.assertEqual(second.pk, first.pk)
        self.assertEqual(second.rows.count(), first.total_items)

    def test_failed_shared_build_keeps_the_previous_rows(self):
        save_shared_root_cause_analytics_snapshot()
        before = SharedRootCauseAnalyticsSnapshotRow.objects.count()

        with patch('core.utils.analytics._bulk_insert_shared_root_cause_rows', side_effect=RuntimeError('disk full')):
            with self.assertRaises(RuntimeError):
                save_shared_root_cause_analytics_snapshot()
        self.assertEqual(SharedRootCauseAnalyticsSnapshotRow.objects.count(), before)
        self.assertEqual(SharedRootCauseAnalyticsSnapshot.objects.get().total_items, before)

    def test_failed_base_lineage_build_keeps_the_previous_rows(self):
        save_base_lineage_root_cause_analytics_snapshot()
        before = BaseLineageRootCauseAnalyticsSnapshotRow.objects.count()
        self.assertGreater(before, 0)

        with patch('core.utils.analytics._bulk_insert_base_lineage_root_cause_rows', side_effect=RuntimeError('disk full')):
            with self.assertRaises(RuntimeError):
                save_base_lineage_root_cause_analytics_snapshot()
        self.assertEqual(BaseLineageRootCauseAnalyticsSnapshotRow.objects.count(), before)
        self.assertEqual(BaseLineageRootCauseAnalyticsSnapshot.objects.get().total_items, before)
