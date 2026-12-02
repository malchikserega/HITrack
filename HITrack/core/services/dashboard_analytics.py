"""Serve the last successful analytics snapshot while a worker refreshes it."""

import logging
from datetime import timedelta

from django.core.cache import cache
from django.db import connection, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from core.models import DashboardAnalyticsSnapshot

logger = logging.getLogger(__name__)
CACHE_KEY = 'hitrack:dashboard:analytics:v2'
REQUEST_KEY = 'hitrack:dashboard:analytics:refresh-requested'
FRESH_FOR = timedelta(minutes=5)


def build_dashboard_analytics_payload():
    from ..utils.analytics import build_dashboard_fixability_analytics, build_dashboard_risk_rankings

    return {
        'risk_rankings': build_dashboard_risk_rankings(limit=5),
        'fixability_analytics': build_dashboard_fixability_analytics(),
        'analytics_generated_at': timezone.now().isoformat(),
    }


def refresh_dashboard_analytics():
    """Run only on a worker. The last successful snapshot survives Redis eviction."""
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_try_advisory_xact_lock(hashtextextended('hitrack:dashboard:analytics', 0))")
            if not cursor.fetchone()[0]:
                return None
        payload = build_dashboard_analytics_payload()
        DashboardAnalyticsSnapshot.objects.update_or_create(pk=1, defaults={'payload': payload})

    try:
        cache.set(CACHE_KEY, payload, timeout=300)
    except Exception:
        logger.warning('Could not cache dashboard analytics', exc_info=True)
    return payload


def _request_refresh():
    from ..tasks import refresh_dashboard_analytics_task

    try:
        if cache.add(REQUEST_KEY, True, timeout=60):
            refresh_dashboard_analytics_task.apply_async(expires=60, retry=False)
    except Exception:
        logger.warning('Could not request dashboard analytics refresh', exc_info=True)


def get_dashboard_analytics():
    try:
        payload = cache.get(CACHE_KEY)
    except Exception:
        logger.warning('Could not read cached dashboard analytics', exc_info=True)
        payload = None
    cache_miss = payload is None
    if cache_miss:
        payload = DashboardAnalyticsSnapshot.objects.filter(pk=1).values_list('payload', flat=True).first()
    if not payload:
        _request_refresh()
        return {'analytics_status': 'preparing', 'analytics_generated_at': None}

    generated_at = parse_datetime(payload['analytics_generated_at'])
    age = timezone.now() - generated_at
    stale = age >= FRESH_FOR
    if stale:
        _request_refresh()
    elif cache_miss:
        try:
            cache.add(CACHE_KEY, payload, timeout=max(1, int((FRESH_FOR - age).total_seconds())))
        except Exception:
            logger.warning('Could not repopulate the dashboard analytics cache', exc_info=True)
    return {**payload, 'analytics_status': 'stale' if stale else 'ready'}
