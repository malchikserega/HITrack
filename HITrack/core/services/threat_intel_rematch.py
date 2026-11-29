"""Pick the images to re-match with Grype when new threat intel arrives.

Stored findings only change when Grype re-matches an image. An image matched
against a Grype database built before an advisory was published cannot show
it, so the weekly KEV / supply-chain view under-reports until the next
rescan. This module finds, for each new entry this week that HITrack has not
confirmed, the current images that contain a named package and whose findings
predate the advisory, so only those are re-matched (from the stored SBOM, no
image pull).

Package names come from the advisory itself (supply-chain entries) or from the
local Grype database (KEV entries only name a CVE): affected package names and
the products of NVD CPEs. The lookup is deliberately loose; Grype makes the
real match.
"""
import json
import logging
import re
import subprocess
from collections import defaultdict
from datetime import datetime, time, timedelta, timezone as dt_timezone
from urllib.parse import unquote

from django.db.models import Q
from django.utils.dateparse import parse_date, parse_datetime

from core.utils.advisory_packages import find_component_versions_by_names, parse_advisory_packages

logger = logging.getLogger(__name__)

# A Grype database built this soon after publication may still miss an advisory.
FEED_LAG = timedelta(days=2)
_UPSTREAM_RE = re.compile(r'[?&]upstream=([^&#]+)', re.IGNORECASE)
_RPM_NAME_RE = re.compile(r'^(.+?)-\d')


# ------------------------------------------------------------------ Grype DB
def _grype(*args, timeout=600):
    return subprocess.run(['grype', *args], capture_output=True, text=True, timeout=timeout, check=False)


def prepare_grype_db():
    """Update the local Grype DB and return its build time (None if unavailable)."""
    try:
        _grype('db', 'update', timeout=1200)
        status = _grype('db', 'status', '-o', 'json', timeout=120)
        payload = json.loads(status.stdout or '{}')
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        logger.warning('Grype DB unavailable for threat-intel re-match: %s', exc)
        return None
    built = parse_datetime(str(payload.get('built') or ''))
    if not built or built.year < 2000:
        return None
    return built


def grype_package_names(identifier):
    """Package names (and NVD CPE products) the Grype DB lists for a vulnerability ID."""
    try:
        result = _grype('db', 'search', '--vuln', identifier, '-o', 'json', timeout=120)
        records = json.loads(result.stdout or '[]')
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        logger.warning('Grype DB search failed for %s: %s', identifier, exc)
        return set()
    names = set()
    for record in records if isinstance(records, list) else []:
        for package in record.get('packages') or []:
            name = (package.get('package') or {}).get('name')
            if name:
                names.add(name)
            cpe = package.get('cpe') or ''
            parts = cpe.split(':')
            if cpe.startswith('cpe:2.3:') and len(parts) > 4 and parts[4] not in ('*', '-'):
                names.add(parts[4].replace('\\', ''))
    return names


# ------------------------------------------------------------------ planning
def _intel_time(value):
    if not value:
        return None
    parsed = parse_datetime(str(value))
    if parsed is None:
        day = parse_date(str(value)[:10])
        if day is None:
            return None
        parsed = datetime.combine(day, time.min)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt_timezone.utc)
    return parsed


def intel_targets(summary, package_lookup):
    """Return ``[(label, published_at, {names})]`` for unconfirmed KEV / advisory entries."""
    targets = []
    for entry in (summary.get('kev_added_this_week') or {}).get('entries') or []:
        if entry.get('currently_present') or not entry.get('vulnerability_id'):
            continue
        names = set(package_lookup(entry['vulnerability_id']))
        product = str(entry.get('product') or '').strip().casefold()
        if product:
            names.update({product, product.replace(' ', '-'), product.replace(' ', '_')})
        targets.append((entry['vulnerability_id'], _intel_time(entry.get('date_added')), names))

    for entry in (summary.get('supply_chain_this_week') or {}).get('entries') or []:
        # Malicious packages are matched by name, never by a scanner.
        if entry.get('currently_present') or entry.get('type') == 'malware':
            continue
        names = {spec.name for spec in parse_advisory_packages(entry)}
        label = entry.get('advisory_id') or entry.get('osv_id') or entry.get('ghsa_id')
        if label and names:
            targets.append((label, _intel_time(entry.get('published_at') or entry.get('modified_at')), names))
    return targets


def _component_keys(lowered_name, purl):
    keys = {lowered_name}
    match = _UPSTREAM_RE.search(purl or '')
    if match:
        upstream = unquote(match.group(1)).casefold().split('@', 1)[0]
        keys.add(upstream)
        rpm_name = _RPM_NAME_RE.match(upstream)
        if rpm_name:
            keys.add(rpm_name.group(1))
    return keys


def plan_threat_intel_rematch(summary, *, package_lookup, db_built=None, images=None):
    """Return ``(image_ids, per_target)``: images to re-match and why.

    ``images`` is the candidate set (default: current images with an SBOM).
    An image qualifies for a target when it contains one of the target's
    package names and its findings come from a Grype DB built before the
    advisory could be in it (and, when known, before ``db_built``).
    """
    from core.models import ComponentVersion, Image
    from core.utils.threat_intel import current_images

    targets = intel_targets(summary, package_lookup)
    all_names = set().union(*(names for _, _, names in targets)) if targets else set()
    if not all_names:
        return [], []

    names_lower = {name.casefold() for name in all_names}
    cv_keys = {}
    for pk, lowered_name, purl in find_component_versions_by_names(all_names).values_list(
        'pk', 'lowered_name', 'purl',
    ):
        keys = _component_keys(lowered_name, purl) & names_lower
        if keys:
            cv_keys[pk] = keys
    if not cv_keys:
        return [], [{'target': label, 'images': 0} for label, _, _ in targets]

    if images is None:
        images = current_images().filter(Q(sbom_data__isnull=False) & ~Q(sbom_data={}))
    links = ComponentVersion.images.through.objects.filter(
        componentversion_id__in=list(cv_keys),
        image_id__in=images.values('pk'),
    ).values_list('componentversion_id', 'image_id')
    images_by_name = defaultdict(set)
    for cv_pk, image_pk in links:
        for key in cv_keys[cv_pk]:
            images_by_name[key].add(image_pk)

    built_at = dict(
        Image.objects.filter(
            pk__in={pk for pks in images_by_name.values() for pk in pks},
        ).values_list('pk', 'grype_db_built')
    )

    selected = {}
    per_target = []
    for label, published_at, names in targets:
        candidates = set().union(*(images_by_name.get(name.casefold(), set()) for name in names))
        stale = set()
        for image_pk in candidates:
            built = built_at.get(image_pk)
            if built is None:
                stale.add(image_pk)
            elif db_built is not None and built >= db_built:
                continue  # already matched against the newest DB available
            elif published_at is None or built < published_at + FEED_LAG:
                stale.add(image_pk)
        for image_pk in stale:
            selected.setdefault(image_pk, built_at.get(image_pk))
        per_target.append({'target': label, 'images': len(candidates), 'stale_images': len(stale)})

    epoch = datetime.min.replace(tzinfo=dt_timezone.utc)
    ordered = sorted(selected, key=lambda pk: selected[pk] or epoch)
    return ordered, per_target
