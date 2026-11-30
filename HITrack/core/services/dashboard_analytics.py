"""Precomputed dashboard analytics (risk rankings and fixability).

Both aggregate over every vulnerable component of every scanned image, which
takes tens of seconds on a few thousand images: too slow to compute while a
browser waits behind a proxy timeout. A periodic task stores the payload in
the cache, and the dashboard reads the stored copy. When no copy is stored
(first start, cache flushed or evicted, cache unavailable) the payload is
computed on the request, as before.
"""

import logging

from django.core.cache import cache
from django.utils import timezone

logger = logging.getLogger(__name__)

CACHE_KEY = 'hitrack:dashboard:analytics:v1'
# Refreshed every five minutes; a copy older than this is never served.
MAX_AGE_SECONDS = 30 * 60


def build_dashboard_analytics_payload():
    from ..utils.analytics import build_dashboard_fixability_analytics, build_dashboard_risk_rankings

    generated_at = timezone.now()
    return {
        'risk_rankings': build_dashboard_risk_rankings(limit=5),
        'fixability_analytics': build_dashboard_fixability_analytics(),
        'analytics_generated_at': generated_at.isoformat(),
    }


def refresh_dashboard_analytics():
    """Compute the payload and store it for the dashboard."""
    payload = build_dashboard_analytics_payload()
    try:
        cache.set(CACHE_KEY, payload, MAX_AGE_SECONDS)
    except Exception as exc:
        logger.warning("Could not store dashboard analytics: %s", exc)
    return payload


def get_dashboard_analytics():
    """The stored payload, or a freshly computed one when none is stored."""
    try:
        payload = cache.get(CACHE_KEY)
    except Exception as exc:
        logger.warning("Could not read stored dashboard analytics: %s", exc)
        payload = None
    if payload is not None:
        return payload
    return refresh_dashboard_analytics()
