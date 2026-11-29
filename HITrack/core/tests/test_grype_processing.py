import copy
from types import SimpleNamespace
from unittest.mock import patch

from django.db import OperationalError, connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from core.models import (
    Component,
    ComponentLocation,
    ComponentVersion,
    ComponentVersionVulnerability,
    Image,
    Vulnerability,
)
from core.services.grype_processing import (
    apply_grype_matches,
    apply_grype_matches_with_retry,
    structural_fingerprint,
)
from core.services.purl import component_identity
from core.tasks import _determine_fix_metadata, process_grype_scan_results
from core.tests.report_storage import TempMediaMixin, attach_reports


def legacy_apply(image, matches):
    """Reference copy of the per-match loop that apply_grype_matches replaced."""
    for match in matches:
        vulnerability_data = match.get('vulnerability', {})
        vuln_id = vulnerability_data.get('id', '')
        severity = vulnerability_data.get('severity', 'UNKNOWN').upper()
        if severity not in {'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NEGLIGIBLE', 'UNKNOWN'}:
            severity = 'UNKNOWN'
        description = vulnerability_data.get('description', '')
        epss_score = 0.0
        epss_data = vulnerability_data.get('epss', [])
        if isinstance(epss_data, list) and epss_data:
            epss_score = epss_data[0].get('epss', 0.0)
        elif isinstance(epss_data, (int, float)):
            epss_score = float(epss_data)
        vulnerability, _ = Vulnerability.objects.get_or_create(vulnerability_id=vuln_id)
        if (vulnerability.severity, vulnerability.description, vulnerability.epss) != (severity, description, epss_score):
            vulnerability.severity, vulnerability.description, vulnerability.epss = severity, description, epss_score
            vulnerability.save()

        artifact = match.get('artifact', {})
        name, ctype, version = artifact.get('name'), artifact.get('type', 'unknown'), artifact.get('version')
        purl, cpes = artifact.get('purl'), artifact.get('cpes', [])
        if not (name and version):
            continue
        identity = component_identity(purl, ctype, name)
        component = Component.objects.filter(identity=identity).order_by('created_at').first()
        if component is None:
            component = Component.objects.create(identity=identity, name=name, type=ctype)
        if component.type == 'unknown' and ctype != 'unknown':
            component.type = ctype
            component.save()
        cv, _ = ComponentVersion.objects.get_or_create(
            version=version, component=component, defaults={'purl': purl, 'cpes': cpes})
        updated = False
        if purl and not cv.purl:
            cv.purl, updated = purl, True
        if cpes and not cv.cpes:
            cv.cpes, updated = cpes, True
        if updated:
            cv.save()
        fix_metadata = _determine_fix_metadata(cv, vulnerability_data)
        cv.images.add(image)
        for location in artifact.get('locations', []):
            annotations = location.get('annotations', {})
            evidence = annotations.get('evidence', '') if annotations else ''
            ComponentLocation.objects.get_or_create(
                component_version=cv, image=image, path=location.get('path', ''),
                defaults={
                    'layer_id': location.get('layerID', ''),
                    'access_path': location.get('accessPath', ''),
                    'evidence_type': evidence if evidence in ('primary', 'supporting') else 'unknown',
                    'annotations': annotations,
                })
        cvv, created = ComponentVersionVulnerability.objects.get_or_create(
            component_version=cv, vulnerability=vulnerability, defaults=fix_metadata)
        if not created and any(getattr(cvv, k) != v for k, v in fix_metadata.items()):
            for k, v in fix_metadata.items():
                setattr(cvv, k, v)
            cvv.save()


def snapshot():
    cv_key = lambda cv: (cv.component.identity, cv.version)  # noqa: E731
    return {
        'vulns': sorted(Vulnerability.objects.values_list(
            'vulnerability_id', 'vulnerability_type', 'severity', 'description', 'epss')),
        'components': sorted(Component.objects.values_list('identity', 'name', 'type')),
        'versions': sorted(
            (cv_key(cv), cv.purl, tuple(cv.cpes or ())) for cv in ComponentVersion.objects.select_related('component')),
        'links': sorted(
            (cv_key(cv), image.name)
            for cv in ComponentVersion.objects.select_related('component') for image in cv.images.all()),
        'locations': sorted(
            (cv_key(loc.component_version), loc.image.name, loc.path, loc.layer_id, loc.access_path,
             loc.evidence_type, repr(loc.annotations))
            for loc in ComponentLocation.objects.select_related('component_version__component', 'image')),
        'cvv': sorted(
            (cv_key(r.component_version), r.vulnerability.vulnerability_id, r.fixable, r.fix, r.fix_state,
             r.fix_status, tuple(r.fix_versions or ()))
            for r in ComponentVersionVulnerability.objects.select_related(
                'component_version__component', 'vulnerability')),
    }


def match(vuln_id, name, version, *, ptype='deb', purl=None, severity='High', epss=None, fix=None,
          locations=None, cpes=None, description='desc'):
    vulnerability = {'id': vuln_id, 'severity': severity, 'description': description}
    if epss is not None:
        vulnerability['epss'] = [{'epss': epss}]
    if fix is not None:
        vulnerability['fix'] = fix
    return {
        'vulnerability': vulnerability,
        'artifact': {
            'name': name, 'version': version, 'type': ptype,
            'purl': purl if purl is not None else f'pkg:{ptype}/debian/{name}@{version}',
            'cpes': cpes or [],
            'locations': locations if locations is not None else [{'path': f'/var/lib/dpkg/{name}'}],
        },
    }


TRICKY_MATCHES = [
    # Same vulnerability twice with different severity/EPSS: last wins.
    match('CVE-2026-0001', 'openssl', '3.0.0', severity='Medium', epss=0.1,
          fix={'state': 'fixed', 'versions': ['3.0.1']}),
    match('CVE-2026-0001', 'libssl3', '3.0.0', severity='Critical', epss=0.4,
          fix={'state': 'fixed', 'versions': ['3.0.2']}),
    # Same (package, vulnerability) pair twice with different fix data: last wins.
    match('CVE-2026-0002', 'openssl', '3.0.0', fix={'state': 'not-fixed', 'versions': []}),
    match('CVE-2026-0002', 'openssl', '3.0.0', fix={'state': 'wont-fix', 'versions': []},
          locations=[{'path': '/usr/lib/libssl.so', 'layerID': 'sha256:l1', 'accessPath': '/x',
                      'annotations': {'evidence': 'primary'}}]),
    # Package first reported without a PURL, then with one -> two identities (legacy and PURL).
    match('GHSA-aaaa-bbbb-cccc', 'requests', '2.0.0', ptype='python', purl='',
          severity='weird', locations=[]),
    match('GHSA-aaaa-bbbb-cccc', 'requests', '2.0.0', ptype='python', purl='pkg:pypi/requests@2.0.0',
          cpes=['cpe:2.3:a:python:requests:2.0.0'], description=None),
    # Duplicate location path within one report: first wins.
    match('CVE-2026-0003', 'zlib', '1.2.13', locations=[
        {'path': '/lib/libz.so', 'layerID': 'first', 'annotations': {'evidence': 'supporting'}},
        {'path': '/lib/libz.so', 'layerID': 'second'},
    ]),
    # Missing version: vulnerability only.
    {'vulnerability': {'id': 'CVE-2026-0004', 'severity': 'Low'}, 'artifact': {'name': 'ghost'}},
]


@patch('core.tasks.update_vulnerability_details_bulk.apply_async',
       return_value=SimpleNamespace(id='enrichment-task'))
class BatchedProcessingParityTests(TestCase):
    def _seed(self):
        """Pre-existing state the batched path must merge into exactly like the old loop."""
        unknown = Component.objects.create(identity='pkg:deb/debian/zlib', name='zlib', type='unknown')
        ComponentVersion.objects.create(component=unknown, version='1.2.13', purl='', cpes=[])
        openssl = Component.objects.create(identity='pkg:deb/debian/openssl', name='openssl', type='deb')
        cv = ComponentVersion.objects.create(component=openssl, version='3.0.0', purl='pkg:deb/debian/openssl@3.0.0',
                                             latest_version='3.0.1')
        stale = Vulnerability.objects.create(vulnerability_id='CVE-2026-0001', severity='LOW', epss=0.9)
        ComponentVersionVulnerability.objects.create(component_version=cv, vulnerability=stale, fix='old')

    def _run_both(self, seed):
        results = []
        for runner in (legacy_apply, lambda image, matches: apply_grype_matches(image, matches)):
            Vulnerability.objects.all().delete()
            Component.objects.all().delete()
            Image.objects.all().delete()
            if seed:
                self._seed()
            first = Image.objects.create(name='registry.example.test/app:1')
            second = Image.objects.create(name='registry.example.test/app:2')
            runner(first, copy.deepcopy(TRICKY_MATCHES))
            runner(second, copy.deepcopy(TRICKY_MATCHES[2:]))
            results.append(snapshot())
        return results

    def test_matches_legacy_loop_on_empty_database(self, _apply_async):
        legacy, batched = self._run_both(seed=False)
        self.assertEqual(batched, legacy)

    def test_matches_legacy_loop_on_existing_rows(self, _apply_async):
        legacy, batched = self._run_both(seed=True)
        self.assertEqual(batched, legacy)

    def test_query_count_does_not_grow_with_matches(self, _apply_async):
        def queries_for(n):
            Vulnerability.objects.all().delete()
            Component.objects.all().delete()
            image = Image.objects.create(name=f'registry.example.test/q:{n}')
            matches = [match(f'CVE-2026-{i:04d}', f'pkg{i}', '1.0', fix={'state': 'fixed', 'versions': ['1.1']})
                       for i in range(n)]
            with CaptureQueriesContext(connection) as ctx:
                apply_grype_matches(image, matches)
            return len(ctx.captured_queries)

        self.assertEqual(queries_for(5), queries_for(60))


@patch('core.tasks.update_vulnerability_details_bulk.apply_async',
       return_value=SimpleNamespace(id='enrichment-task'))
class FingerprintSkipTests(TempMediaMixin, TestCase):
    def setUp(self):
        self.report = {'matches': [
            match('CVE-2026-1000', 'openssl', '3.0.0', epss=0.1, fix={'state': 'not-fixed'}),
            match('CVE-2026-1001', 'zlib', '1.2.13'),
        ]}
        self.image = attach_reports(Image.objects.create(name='registry.example.test/fp:1'), grype=self.report)

    def _process(self):
        result = process_grype_scan_results.run(str(self.image.uuid))
        self.assertEqual(result['status'], 'success')
        self.image.refresh_from_db()

    def test_unchanged_structure_still_refreshes_grype_database_fields(self, _apply_async):
        self._process()
        fingerprint = self.image.grype_fingerprint
        self.assertTrue(fingerprint)

        # New Grype DB: EPSS, severity and fix availability change; packages/paths do not.
        updated = copy.deepcopy(self.report)
        updated['matches'][0]['vulnerability'].update(
            severity='Critical', epss=[{'epss': 0.8}], fix={'state': 'fixed', 'versions': ['3.0.9']})
        self.assertEqual(structural_fingerprint(updated['matches']), fingerprint)
        attach_reports(self.image, grype=updated)

        with patch('core.services.grype_processing.apply_grype_matches', wraps=apply_grype_matches) as spy:
            self._process()
        self.assertIs(spy.call_args.kwargs['structural'], False)

        vuln = Vulnerability.objects.get(vulnerability_id='CVE-2026-1000')
        self.assertEqual((vuln.severity, vuln.epss), ('CRITICAL', 0.8))
        cvv = ComponentVersionVulnerability.objects.get(vulnerability=vuln)
        self.assertEqual((cvv.fixable, cvv.fix_status, cvv.fix_versions), (True, 'available', ['3.0.9']))

    def test_new_package_runs_structural_step(self, _apply_async):
        self._process()
        changed = copy.deepcopy(self.report)
        changed['matches'].append(match('CVE-2026-1002', 'curl', '8.0.0'))
        attach_reports(self.image, grype=changed)

        self._process()

        self.assertTrue(self.image.component_versions.filter(component__name='curl').exists())
        self.assertTrue(ComponentLocation.objects.filter(image=self.image, path='/var/lib/dpkg/curl').exists())
        self.assertEqual(self.image.grype_fingerprint, structural_fingerprint(changed['matches']))

    def test_missing_rows_force_structural_step_despite_same_fingerprint(self, _apply_async):
        self._process()
        Component.objects.filter(name='zlib').delete()  # cascades to its version, link and location

        self._process()

        self.assertTrue(self.image.component_versions.filter(component__name='zlib').exists())
        self.assertTrue(ComponentLocation.objects.filter(image=self.image, path='/var/lib/dpkg/zlib').exists())

    def test_stored_report_is_not_rewritten(self, _apply_async):
        with CaptureQueriesContext(connection) as ctx:
            self._process()
        image_updates = [q['sql'] for q in ctx.captured_queries if q['sql'].startswith('UPDATE "core_image"')]
        self.assertTrue(any('"grype_fingerprint"' in sql for sql in image_updates))
        # Only the small result columns are written; the report itself is in storage.
        self.assertFalse(any('"grype_artifact_id"' in sql for sql in image_updates))


class DeadlockRetryTests(TestCase):
    @patch('core.services.grype_processing.time.sleep')
    def test_deadlock_is_retried(self, _sleep):
        with patch('core.services.grype_processing.apply_grype_matches',
                   side_effect=[OperationalError('deadlock detected'), {'structural': True}]) as apply:
            self.assertEqual(apply_grype_matches_with_retry(None, []), {'structural': True})
        self.assertEqual(apply.call_count, 2)

    @patch('core.services.grype_processing.time.sleep')
    def test_other_database_errors_are_not_retried(self, _sleep):
        with patch('core.services.grype_processing.apply_grype_matches',
                   side_effect=OperationalError('connection refused')) as apply:
            with self.assertRaises(OperationalError):
                apply_grype_matches_with_retry(None, [])
        self.assertEqual(apply.call_count, 1)

    @patch('core.services.grype_processing.time.sleep')
    def test_gives_up_after_the_last_attempt(self, _sleep):
        with patch('core.services.grype_processing.apply_grype_matches',
                   side_effect=OperationalError('deadlock detected')) as apply:
            with self.assertRaises(OperationalError):
                apply_grype_matches_with_retry(None, [], attempts=3)
        self.assertEqual(apply.call_count, 3)
