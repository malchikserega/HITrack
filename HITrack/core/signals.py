from django.db import transaction
from django.db.models.signals import post_delete
from django.dispatch import receiver

from core.models import ScanArtifact


@receiver(post_delete, sender=ScanArtifact)
def delete_scan_artifact_file(sender, instance, **kwargs):
    # Covers pruning and image deletion (cascade). Deferred to commit so a
    # rolled-back delete never leaves a row without its file.
    from core.services.scan_artifacts import delete_artifact_file

    storage_key = instance.storage_key
    transaction.on_commit(lambda: delete_artifact_file(storage_key))
