from django.test import TestCase

from core.models import Image, RepositoryTag
from core.tests.legacy_risk_rankings import legacy_dashboard_risk_rankings
from core.tests.test_root_cause_snapshots import SharedRootCauseFixture
from core.utils.analytics import build_dashboard_risk_rankings

ASSET_TYPES = ('vulnerabilities', 'repositories', 'tags', 'images', 'releases')


class DashboardRiskRankingsParityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        SharedRootCauseFixture.build()

    def assert_rankings_match(self, actual, expected):
        self.assertEqual(set(actual), set(expected))
        for asset_type in ASSET_TYPES:
            self.assertEqual(len(actual[asset_type]), len(expected[asset_type]), asset_type)
            for actual_item, expected_item in zip(actual[asset_type], expected[asset_type]):
                actual_item, expected_item = dict(actual_item), dict(expected_item)
                # Sums of the same scores in another order may differ in the last float bit.
                self.assertAlmostEqual(
                    actual_item.pop('weighted_risk_score'), expected_item.pop('weighted_risk_score'),
                    places=6, msg=asset_type,
                )
                self.assertEqual(actual_item, expected_item, asset_type)

    def test_full_rankings_match_the_aggregate_queries(self):
        expected = legacy_dashboard_risk_rankings(limit=1000)
        actual = build_dashboard_risk_rankings(limit=1000)

        for asset_type in ASSET_TYPES:
            self.assertTrue(expected[asset_type], asset_type)
        for asset_type in ('vulnerabilities', 'repositories', 'tags', 'images'):
            self.assertGreater(len(expected[asset_type]), 3, asset_type)
        self.assert_rankings_match(actual, expected)

    def test_fixture_has_tags_shared_by_several_scanned_images(self):
        shared = [
            tag for tag in RepositoryTag.objects.all()
            if tag.images.filter(scan_status='success').count() > 1
        ]
        self.assertTrue(shared)

    def test_top_n_matches(self):
        self.assert_rankings_match(build_dashboard_risk_rankings(limit=3), legacy_dashboard_risk_rankings(limit=3))

    def test_unscanned_images_do_not_count(self):
        before = build_dashboard_risk_rankings(limit=1000)
        Image.objects.filter(scan_status='success').update(scan_status='error')
        after = build_dashboard_risk_rankings(limit=1000)

        self.assertTrue(before['images'])
        self.assertEqual(after, {asset_type: [] for asset_type in ASSET_TYPES})

    def test_reads_each_table_once(self):
        with self.assertNumQueries(7):
            build_dashboard_risk_rankings()
