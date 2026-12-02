from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from django_celery_beat.models import PeriodicTask
from rest_framework.test import APIClient

from core.services import dashboard_analytics
from core.tasks import refresh_dashboard_analytics_task
from core.tests.test_root_cause_snapshots import SharedRootCauseFixture

LOCMEM = {'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache', 'LOCATION': 'dashboard-analytics'}}


@override_settings(CACHES=LOCMEM)
class DashboardAnalyticsCacheTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        SharedRootCauseFixture.build()

    def setUp(self):
        cache.clear()
        self.client = APIClient(SERVER_NAME='localhost')
        self.client.force_authenticate(get_user_model().objects.create_user(username='viewer', password='pw-test'))

    def test_task_stores_the_payload_and_reads_need_no_queries(self):
        result = refresh_dashboard_analytics_task()

        self.assertEqual(result['status'], 'success')
        with self.assertNumQueries(0):
            stored = dashboard_analytics.get_dashboard_analytics()
        self.assertEqual(stored['analytics_generated_at'], result['generated_at'])
        self.assertTrue(stored['risk_rankings']['images'])
        self.assertIn('breakdown', stored['fixability_analytics'])

    @patch.object(refresh_dashboard_analytics_task, 'apply_async')
    def test_cold_requests_queue_once_without_computing(self, enqueue):
        with patch.object(dashboard_analytics, 'build_dashboard_analytics_payload',
                          side_effect=AssertionError('must not compute on request')):
            for _ in range(2):
                payload = dashboard_analytics.get_dashboard_analytics()
                self.assertEqual(payload['analytics_status'], 'preparing')

        enqueue.assert_called_once_with(expires=60, retry=False)

    def test_endpoint_serves_the_stored_copy(self):
        stored = dashboard_analytics.refresh_dashboard_analytics()

        with patch.object(dashboard_analytics, 'build_dashboard_analytics_payload',
                          side_effect=AssertionError('must not recompute')):
            response = self.client.get('/api/stats/dashboard-analytics/')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['analytics_generated_at'], stored['analytics_generated_at'])
        self.assertEqual(response.json()['risk_rankings']['images'][0]['uuid'], stored['risk_rankings']['images'][0]['uuid'])

    @patch.object(refresh_dashboard_analytics_task, 'apply_async')
    def test_evicted_cache_serves_the_last_snapshot(self, enqueue):
        stored = dashboard_analytics.refresh_dashboard_analytics()
        cache.delete(dashboard_analytics.CACHE_KEY)
        with self.assertNumQueries(1):
            payload = dashboard_analytics.get_dashboard_analytics()

        self.assertEqual(payload['analytics_generated_at'], stored['analytics_generated_at'])
        self.assertEqual(payload['analytics_status'], 'ready')
        enqueue.assert_not_called()

    def test_cache_outage_still_serves_the_last_successful_snapshot(self):
        stored = dashboard_analytics.refresh_dashboard_analytics()
        with patch.object(dashboard_analytics.cache, 'get', side_effect=ConnectionError('down')):
            payload = dashboard_analytics.get_dashboard_analytics()

        self.assertEqual(payload['analytics_generated_at'], stored['analytics_generated_at'])


class DashboardAnalyticsScheduleTests(TestCase):
    def test_refresh_is_scheduled_every_five_minutes(self):
        task = PeriodicTask.objects.get(name='HITrack: Dashboard analytics refresh')

        self.assertEqual(task.task, 'Refresh Dashboard Analytics')
        self.assertTrue(task.enabled)
        self.assertEqual((task.interval.every, task.interval.period), (5, 'minutes'))
        self.assertLess(task.expire_seconds, 300)
