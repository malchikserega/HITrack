"""Batched persistence of Grype matches.

Applies a Grype report to the database with a fixed number of bulk queries instead of
several queries per match. The resulting rows are the same as the historical per-match
loop produced:

* Vulnerability severity/description/EPSS follow the last match for an ID.
* Components resolve by identity; the oldest row wins when duplicates exist. A component
  typed ``unknown`` takes the first concrete type reported for it.
* Component versions get PURL/CPEs filled only while still empty (first value wins).
* Image links and component locations are add-only; an existing location is never changed.
* Component-vulnerability fix metadata follows the last match for a pair.

The image links and locations (the "structural" part) depend only on which packages,
paths and vulnerabilities were matched. ``structural_fingerprint`` hashes exactly that, so
callers can skip the structural step when an image was already processed with the same
fingerprint. Grype-database fields (severity, EPSS, fix state, ...) are always applied.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

import random
import time

from django.db import OperationalError
from django.utils import timezone

from core.models import (
    Component,
    ComponentLocation,
    ComponentVersion,
    ComponentVersionVulnerability,
    Vulnerability,
)
from core.services.purl import component_identity

_SEVERITIES = {'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NEGLIGIBLE', 'UNKNOWN'}
_FIX_FIELDS = ['fixable', 'fix', 'fix_state', 'fix_status', 'fix_versions']


@dataclass
class _Match:
    vuln_id: str
    severity: str
    description: str
    epss: float
    vulnerability_data: dict
    name: str | None
    version: str | None
    component_type: str
    purl: str | None
    cpes: list
    locations: list = field(default_factory=list)

    @property
    def identity(self) -> str | None:
        if not (self.name and self.version):
            return None
        return component_identity(self.purl, self.component_type, self.name)


def _parse(match: dict) -> _Match:
    vulnerability_data = match.get('vulnerability', {}) or {}
    severity = (vulnerability_data.get('severity') or 'UNKNOWN').upper()
    if severity not in _SEVERITIES:
        severity = 'UNKNOWN'
    epss = 0.0
    epss_data = vulnerability_data.get('epss', [])
    if isinstance(epss_data, list) and epss_data:
        epss = epss_data[0].get('epss', 0.0)
    elif isinstance(epss_data, (int, float)):
        epss = float(epss_data)
    artifact = match.get('artifact', {}) or {}
    return _Match(
        vuln_id=vulnerability_data.get('id', '') or '',
        severity=severity,
        description=vulnerability_data.get('description', ''),
        epss=epss,
        vulnerability_data=vulnerability_data,
        name=artifact.get('name'),
        version=artifact.get('version'),
        component_type=artifact.get('type', 'unknown'),
        purl=artifact.get('purl'),
        cpes=artifact.get('cpes', []),
        locations=artifact.get('locations', []) or [],
    )


def structural_fingerprint(matches: list[dict]) -> str:
    """Hash of everything the structural step writes: package identity, version,
    vulnerability and location paths per match."""
    rows = set()
    for raw in matches:
        m = _parse(raw)
        paths = tuple(sorted({(loc.get('path', '') or '') for loc in m.locations}))
        rows.add((m.identity or '', m.version or '', m.vuln_id, paths))
    digest = hashlib.sha256()
    for row in sorted(rows):
        digest.update(repr(row).encode('utf-8'))
        digest.update(b'\n')
    return digest.hexdigest()


def _evidence_type(annotations) -> str:
    evidence = (annotations or {}).get('evidence', '') if isinstance(annotations, dict) else ''
    return evidence if evidence in ('primary', 'supporting') else 'unknown'


_DEADLOCK_SQLSTATE = '40P01'


def _is_deadlock(exc: Exception) -> bool:
    cause = getattr(exc, '__cause__', None)
    return getattr(cause, 'pgcode', None) == _DEADLOCK_SQLSTATE or 'deadlock detected' in str(exc)


def apply_grype_matches_with_retry(image, matches, *, structural=True, attempts=3) -> dict:
    """apply_grype_matches, retried on deadlock. Each step is idempotent, so a partially
    applied attempt is safe to repeat."""
    for attempt in range(1, attempts + 1):
        try:
            return apply_grype_matches(image, matches, structural=structural)
        except OperationalError as exc:
            if attempt == attempts or not _is_deadlock(exc):
                raise
            time.sleep(0.2 * attempt + random.random() * 0.3)


def apply_grype_matches(image, matches: list[dict], *, structural: bool = True) -> dict:
    """Persist ``matches`` for ``image``. Returns ``{'vulnerabilities': {id: Vulnerability},
    'new_vulnerabilities': [Vulnerability], 'structural': bool}``."""
    from core.tasks import _determine_fix_metadata

    parsed = [m for m in (_parse(raw) for raw in matches) if m.vuln_id]
    now = timezone.now()

    # Vulnerabilities: last match wins for severity/description/EPSS.
    desired_vuln = {m.vuln_id: m for m in parsed}
    vulns = {v.vulnerability_id: v for v in Vulnerability.objects.filter(vulnerability_id__in=desired_vuln)}
    # Every bulk write below orders its rows by key so concurrent workers lock rows in the
    # same order (unordered batches deadlock against each other).
    missing_ids = sorted(vid for vid in desired_vuln if vid not in vulns)
    if missing_ids:
        Vulnerability.objects.bulk_create(
            [
                Vulnerability(
                    vulnerability_id=vid,
                    severity=desired_vuln[vid].severity,
                    description=desired_vuln[vid].description,
                    epss=desired_vuln[vid].epss,
                )
                for vid in missing_ids
            ],
            ignore_conflicts=True,
        )
        vulns.update({v.vulnerability_id: v for v in Vulnerability.objects.filter(vulnerability_id__in=missing_ids)})
    new_vulnerabilities = [vulns[vid] for vid in missing_ids if vid in vulns]
    changed_vulns = []
    for vid, m in desired_vuln.items():
        v = vulns.get(vid)
        if v is None:
            continue
        if (v.severity, v.description, v.epss) != (m.severity, m.description, m.epss):
            v.severity, v.description, v.epss, v.updated_at = m.severity, m.description, m.epss, now
            changed_vulns.append(v)
    if changed_vulns:
        changed_vulns.sort(key=lambda v: v.pk)
        Vulnerability.objects.bulk_update(changed_vulns, ['severity', 'description', 'epss', 'updated_at'], batch_size=500)

    package_matches = [m for m in parsed if m.identity]
    if not package_matches:
        return {'vulnerabilities': vulns, 'new_vulnerabilities': new_vulnerabilities, 'structural': structural}

    # Components: oldest row per identity; create the missing ones from the first match.
    first_by_identity: dict[str, _Match] = {}
    concrete_type: dict[str, str] = {}
    for m in package_matches:
        first_by_identity.setdefault(m.identity, m)
        if m.component_type != 'unknown':
            concrete_type.setdefault(m.identity, m.component_type)

    def load_components(identities):
        found = {}
        for c in Component.objects.filter(identity__in=identities).order_by('created_at', 'pk'):
            found.setdefault(c.identity, c)
        return found

    components = load_components(list(first_by_identity))
    missing_identities = sorted(i for i in first_by_identity if i not in components)
    if missing_identities:
        Component.objects.bulk_create([
            Component(
                identity=i,
                name=first_by_identity[i].name,
                type=first_by_identity[i].component_type,
            )
            for i in missing_identities
        ])
        # Re-read so concurrent workers converge on the oldest row per identity.
        components = load_components(list(first_by_identity))
    retyped = []
    for identity, component in components.items():
        if component.type == 'unknown' and identity in concrete_type:
            component.type, component.updated_at = concrete_type[identity], now
            retyped.append(component)
    if retyped:
        retyped.sort(key=lambda c: c.pk)
        Component.objects.bulk_update(retyped, ['type', 'updated_at'], batch_size=500)

    # Component versions: create missing; fill PURL/CPEs only while empty.
    wanted_cv: dict[tuple, dict] = {}
    for m in package_matches:
        key = (components[m.identity].pk, m.version)
        slot = wanted_cv.setdefault(key, {'purl': None, 'cpes': None, 'first': m})
        if m.purl and slot['purl'] is None:
            slot['purl'] = m.purl
        if m.cpes and slot['cpes'] is None:
            slot['cpes'] = m.cpes

    def load_versions():
        rows = ComponentVersion.objects.filter(
            component_id__in={k[0] for k in wanted_cv},
            version__in={k[1] for k in wanted_cv},
        ).select_related('component')
        return {(cv.component_id, cv.version): cv for cv in rows if (cv.component_id, cv.version) in wanted_cv}

    versions = load_versions()
    missing_cv = sorted((k for k in wanted_cv if k not in versions), key=lambda k: (str(k[0]), k[1]))
    if missing_cv:
        ComponentVersion.objects.bulk_create(
            [
                ComponentVersion(
                    component_id=k[0],
                    version=k[1],
                    purl=wanted_cv[k]['first'].purl,
                    cpes=wanted_cv[k]['first'].cpes,
                )
                for k in missing_cv
            ],
            ignore_conflicts=True,
        )
        versions = load_versions()
    filled = []
    for key, cv in versions.items():
        slot, changed = wanted_cv[key], False
        if slot['purl'] and not cv.purl:
            cv.purl, changed = slot['purl'], True
        if slot['cpes'] and not cv.cpes:
            cv.cpes, changed = slot['cpes'], True
        if changed:
            cv.updated_at = now
            filled.append(cv)
    if filled:
        filled.sort(key=lambda cv: cv.pk)
        ComponentVersion.objects.bulk_update(filled, ['purl', 'cpes', 'updated_at'], batch_size=500)

    def cv_for(m: _Match):
        return versions.get((components[m.identity].pk, m.version))

    # An unchanged fingerprint implies these rows already existed; if any had to be created,
    # the earlier state is not what the fingerprint describes, so do the full step.
    if missing_identities or missing_cv:
        structural = True

    # Structural: image links and locations (add-only).
    if structural:
        linked = set(image.component_versions.values_list('pk', flat=True))
        to_link = {cv.pk for cv in versions.values()} - linked
        if to_link:
            image.component_versions.add(*sorted(to_link))

        existing_locations = set(
            ComponentLocation.objects.filter(image=image).values_list('component_version_id', 'path')
        )
        new_locations = {}
        for m in package_matches:
            cv = cv_for(m)
            if cv is None:
                continue
            for location in m.locations:
                path = location.get('path', '')
                key = (cv.pk, path)
                if key in existing_locations or key in new_locations:
                    continue
                annotations = location.get('annotations', {})
                new_locations[key] = ComponentLocation(
                    component_version=cv,
                    image=image,
                    path=path,
                    layer_id=location.get('layerID', ''),
                    access_path=location.get('accessPath', ''),
                    evidence_type=_evidence_type(annotations),
                    annotations=annotations,
                )
        if new_locations:
            ordered = [new_locations[k] for k in sorted(new_locations, key=lambda k: (str(k[0]), k[1]))]
            ComponentLocation.objects.bulk_create(ordered, ignore_conflicts=True, batch_size=1000)

    # Component-vulnerability pairs: last match wins for fix metadata.
    wanted_cvv: dict[tuple, dict] = {}
    for m in package_matches:
        cv, v = cv_for(m), vulns.get(m.vuln_id)
        if cv is None or v is None:
            continue
        wanted_cvv[(cv.pk, v.pk)] = _determine_fix_metadata(cv, m.vulnerability_data)

    def load_cvv():
        rows = ComponentVersionVulnerability.objects.filter(
            component_version_id__in={k[0] for k in wanted_cvv},
            vulnerability_id__in={k[1] for k in wanted_cvv},
        )
        return {(r.component_version_id, r.vulnerability_id): r for r in rows
                if (r.component_version_id, r.vulnerability_id) in wanted_cvv}

    pairs = load_cvv() if wanted_cvv else {}
    missing_pairs = sorted((k for k in wanted_cvv if k not in pairs), key=lambda k: (str(k[0]), str(k[1])))
    if missing_pairs:
        ComponentVersionVulnerability.objects.bulk_create(
            [
                ComponentVersionVulnerability(component_version_id=k[0], vulnerability_id=k[1], **wanted_cvv[k])
                for k in missing_pairs
            ],
            ignore_conflicts=True,
            batch_size=1000,
        )
        pairs = load_cvv()
    changed_pairs = []
    for key, row in pairs.items():
        metadata = wanted_cvv[key]
        if any(getattr(row, name) != metadata[name] for name in _FIX_FIELDS):
            for name in _FIX_FIELDS:
                setattr(row, name, metadata[name])
            row.updated_at = now
            changed_pairs.append(row)
    if changed_pairs:
        changed_pairs.sort(key=lambda r: r.pk)
        ComponentVersionVulnerability.objects.bulk_update(changed_pairs, _FIX_FIELDS + ['updated_at'], batch_size=500)

    return {'vulnerabilities': vulns, 'new_vulnerabilities': new_vulnerabilities, 'structural': structural}
