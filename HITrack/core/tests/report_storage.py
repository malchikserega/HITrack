"""Test helpers for stored scanner reports (core.services.scan_artifacts)."""
import shutil
import tempfile

from django.test import override_settings

from core.services.scan_artifacts import pointer_field, store_image_report


class TempMediaMixin:
    """Point Django storage at a throwaway directory for the whole test class."""

    @classmethod
    def setUpClass(cls):
        cls._media_root = tempfile.mkdtemp(prefix='hitrack-test-media-')
        cls._media_override = override_settings(MEDIA_ROOT=cls._media_root)
        cls._media_override.enable()
        try:
            super().setUpClass()
        except Exception:
            cls._media_override.disable()
            shutil.rmtree(cls._media_root, ignore_errors=True)
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            super().tearDownClass()
        finally:
            cls._media_override.disable()
            shutil.rmtree(cls._media_root, ignore_errors=True)


def attach_reports(image, *, sbom=None, grype=None, scan_run=None):
    """Store the given reports as the image's current ones and save the pointers."""
    update_fields = []
    for kind, payload in (('sbom', sbom), ('grype', grype)):
        if payload is not None:
            store_image_report(image, kind, payload, scan_run=scan_run)
            update_fields.append(pointer_field(kind))
    if update_fields:
        image.save(update_fields=update_fields)
    return image
