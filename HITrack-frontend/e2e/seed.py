"""Seed a disposable Django database for the report browser test."""

from datetime import timedelta
import os

from django.contrib.auth import get_user_model
from django.utils import timezone

from core.models import (
    Cluster, ClusterImage, Component, ComponentVersion, ComponentVersionVulnerability, Image, ScanRun, Vulnerability,
)
from core.tests.report_storage import attach_reports
from core.utils.image_vulnerability_summary import build_grype_vulnerability_summary

user, _ = get_user_model().objects.get_or_create(username='report-browser-test')
user.set_password(os.environ['REPORT_TEST_PASSWORD'])
user.save(update_fields=['password'])

package = Component.objects.create(name='browser-demo-package', type='deb')
version = ComponentVersion.objects.create(component=package, version='1.0')
finding = Vulnerability.objects.create(vulnerability_id='CVE-2024-0001', severity='HIGH')
ComponentVersionVulnerability.objects.create(component_version=version, vulnerability=finding)

now = timezone.now()
for index in range(12):
    clean = index == 11
    name = 'report-page-two-clean' if clean else 'report-page-one-findings' if index == 0 else f'report-filler-{index}'
    image = Image.objects.create(
        name=f'registry.example.test/{name}:1', scan_status='success' if index in (0, 11) else 'none',
    )
    if index in (0, 11):
        version.images.add(image)
        report = {'matches': [] if clean else [{
            'artifact': {'name': package.name, 'type': package.type, 'version': version.version},
            'vulnerability': {'id': finding.vulnerability_id, 'severity': 'High', 'fix': {'versions': ['1.1']}},
        }]}
        attach_reports(image, grype=report)
        image.vulnerability_summary = build_grype_vulnerability_summary(report)
        image.save(update_fields=['vulnerability_summary'])
    Image.objects.filter(pk=image.pk).update(updated_at=now - timedelta(minutes=index))


cluster = Cluster.objects.create(name='Browser progress cluster')
for index, status in ((1, 'pending'), (2, 'error')):
    image = Image.objects.get(name=f'registry.example.test/report-filler-{index}:1')
    Image.objects.filter(pk=image.pk).update(scan_status=status)
    ClusterImage.objects.create(cluster=cluster, image=image, source_reference=image.name)
    if status == 'error':
        ScanRun.objects.create(
            image=image, status='failed', finished_at=now,
            idempotency_key='browser-progress-test', error_message='Registry pull timed out',
        )
