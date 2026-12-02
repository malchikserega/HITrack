from django.db import transaction
from django.db.models.signals import post_delete
from django.dispatch import receiver

from core.models import ScanArtifact, VulnerabilityReportJob


@receiver(post_delete, sender=ScanArtifact)
def delete_scan_artifact_file(sender, instance, **kwargs):
    # Covers pruning and image deletion (cascade). Deferred to commit so a
    # rolled-back delete never leaves a row without its file.
    from core.services.scan_artifacts import delete_artifact_file

    storage_key = instance.storage_key
    transaction.on_commit(lambda: delete_artifact_file(storage_key))


@receiver(post_delete, sender=VulnerabilityReportJob)
def delete_vulnerability_report(sender, instance, **kwargs):
    from core.services.vulnerability_reports import report_path

    path = report_path(instance.pk)

    def delete_files():
        path.unlink(missing_ok=True)
        path.with_suffix('.partial').unlink(missing_ok=True)

    transaction.on_commit(delete_files, robust=True)
