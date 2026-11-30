"""Raw scanner reports (Syft SBOM, Grype JSON) kept as files in Django storage.

Reports run to tens or hundreds of megabytes. Keeping them in ``core_image``
made every status save rewrite them and bloated the table, so the database
only holds a ``ScanArtifact`` row per stored report plus a pointer from the
image to the report its current results came from (``Image.sbom_artifact`` /
``Image.grype_artifact``). Everything that needs a report goes through this
module.

* Files are gzip-compressed canonical JSON (``.json.gz``). Older artifacts are
  plain ``.json``; both are read transparently.
* ``ScanArtifact.checksum`` is the sha256 of the canonical *uncompressed* JSON,
  so identical reports deduplicate regardless of how they are stored.
* Superseded artifacts are pruned down to ``SCAN_ARTIFACT_RETENTION`` per
  image and kind; the artifact an image currently points at is never pruned.
"""
import contextlib
import gzip
import hashlib
import json
import logging
import shutil
import tempfile

from django.conf import settings
from django.core.files import File
from django.core.files.base import ContentFile
from django.core.files.storage import default_storage
from django.db import IntegrityError, transaction
from django.db.models import Count, Q
from django.utils import timezone

from core.models import Image, ScanArtifact

logger = logging.getLogger(__name__)

REPORT_KINDS = ('sbom', 'grype')
POINTER_FIELDS = {'sbom': 'sbom_artifact', 'grype': 'grype_artifact'}
GZIP_SUFFIX = '.json.gz'
LEGACY_SUFFIX = '.json'
DEFAULT_RETENTION = 2
_COPY_CHUNK = 1024 * 1024


def pointer_field(kind):
    """Name of the Image field that points at the current report of ``kind``."""
    try:
        return POINTER_FIELDS[kind]
    except KeyError:
        raise ValueError(f'unknown report kind: {kind!r}') from None


def has_report_q(kind, prefix=''):
    """``Q`` matching images that have a current report of ``kind`` (``prefix`` for joins)."""
    return Q(**{f'{prefix}{pointer_field(kind)}__isnull': False})


def canonical_json_bytes(payload):
    # The exact encoding the checksum of every existing artifact was computed over.
    return json.dumps(payload, separators=(',', ':'), sort_keys=True).encode()


def report_checksum(payload):
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def artifact_storage_key(image_id, kind, checksum):
    return f'scan-artifacts/{image_id}/{kind}/{checksum}{GZIP_SUFFIX}'


def is_compressed(artifact_or_key):
    key = getattr(artifact_or_key, 'storage_key', artifact_or_key)
    return key.endswith('.gz')


def _gzip_bytes(data):
    # mtime=0 keeps the compressed bytes deterministic for equal content.
    return gzip.compress(data, compresslevel=6, mtime=0)


# ------------------------------------------------------------------ reading
@contextlib.contextmanager
def open_artifact(artifact):
    """Yield a binary file object with the artifact's uncompressed JSON."""
    raw = default_storage.open(artifact.storage_key, 'rb')
    try:
        if is_compressed(artifact):
            with gzip.GzipFile(fileobj=raw, mode='rb') as stream:
                yield stream
        else:
            yield raw
    finally:
        raw.close()


def read_artifact(artifact):
    """Return the parsed JSON of one artifact."""
    with open_artifact(artifact) as stream:
        return json.load(stream)


def artifact_content_checksum(artifact):
    """sha256 of the artifact's uncompressed content, streamed."""
    digest = hashlib.sha256()
    with open_artifact(artifact) as stream:
        for chunk in iter(lambda: stream.read(_COPY_CHUNK), b''):
            digest.update(chunk)
    return digest.hexdigest()


def write_artifact_to_path(artifact, path):
    """Write the uncompressed JSON of an artifact to a local file (e.g. a scanner input)."""
    with open_artifact(artifact) as stream, open(path, 'wb') as target:
        shutil.copyfileobj(stream, target, _COPY_CHUNK)


def current_report_artifact(image, kind):
    """The artifact behind an image's current ``kind`` results, or None.

    The image's pointer is authoritative. Without one (an image whose report
    was reset by a new scan, or one not linked yet) the artifact of its latest
    successful scan run is used, else its newest artifact.
    """
    field = pointer_field(kind)
    artifact_id = getattr(image, f'{field}_id', None)
    if artifact_id:
        artifact = ScanArtifact.objects.filter(pk=artifact_id).first()
        if artifact is not None:
            return artifact
    artifacts = ScanArtifact.objects.filter(image_id=image.pk, kind=kind)
    from_success = artifacts.filter(scan_run__status='success').order_by(
        '-scan_run__finished_at', '-created_at',
    ).first()
    return from_success or artifacts.order_by('-created_at').first()


def load_image_report(image, kind, cache=None):
    """Return an image's current ``kind`` report (parsed JSON) or None.

    ``cache`` is an optional dict owned by the caller, used to avoid parsing the
    same artifact twice within one task; nothing is cached beyond it.
    """
    artifact = current_report_artifact(image, kind)
    if artifact is None:
        return None
    if cache is not None and artifact.pk in cache:
        return cache[artifact.pk]
    try:
        payload = read_artifact(artifact)
    except FileNotFoundError:
        logger.error('Stored %s report %s of image %s is missing', kind, artifact.storage_key, image.pk)
        return None
    if cache is not None:
        cache[artifact.pk] = payload
    return payload


# ------------------------------------------------------------------ writing
def _save_new_file(key, content, checksum):
    """Save ``content`` at exactly ``key`` and return the stored size.

    A file already at ``key`` without an artifact row can be the remains of an
    interrupted write (rows are created only after a complete write), so it is
    reused only when its content matches ``checksum``.
    """
    if default_storage.exists(key):
        try:
            intact = artifact_content_checksum(ScanArtifact(storage_key=key)) == checksum
        except (OSError, EOFError, ValueError):
            intact = False
        if intact:
            return default_storage.size(key)
        logger.warning('Replacing incomplete scan artifact file %s', key)
        default_storage.delete(key)
    try:
        saved_key = default_storage.save(key, content)
    except Exception:
        # Do not leave a partial file behind (e.g. disk full).
        if default_storage.exists(key):
            default_storage.delete(key)
        raise
    # Storage backends rename on collision; the key must stay checksum-derived.
    if saved_key != key:
        default_storage.delete(saved_key)
        raise RuntimeError(f'storage saved {key} as {saved_key}')
    return default_storage.size(key)


def _upsert_artifact(image, kind, checksum, write_file, *, scan_run=None, scanner_version='', touch=True):
    """Get or create the artifact for ``(image, kind, checksum)``.

    ``write_file(key) -> size`` stores the content when no usable file exists.
    An existing artifact for the same content is reused; with ``touch`` it is
    moved to the front (created_at, scan_run) because it is the latest result.
    """
    artifact = ScanArtifact.objects.filter(image_id=image.pk, kind=kind, checksum=checksum).first()
    if artifact is not None and default_storage.exists(artifact.storage_key):
        if touch:
            changes = {'created_at': timezone.now()}
            if scan_run is not None:
                changes['scan_run'] = scan_run
            ScanArtifact.objects.filter(pk=artifact.pk).update(**changes)
            for name, value in changes.items():
                setattr(artifact, name, value)
        return artifact

    key = artifact_storage_key(image.pk, kind, checksum)
    size = write_file(key)
    if artifact is not None:
        # The row survived but its file did not: point it at the rewritten file.
        artifact.storage_key = key
        artifact.size_bytes = size
        update_fields = ['storage_key', 'size_bytes']
        if touch:
            artifact.created_at = timezone.now()
            update_fields.append('created_at')
        artifact.save(update_fields=update_fields)
        return artifact
    try:
        with transaction.atomic():
            return ScanArtifact.objects.create(
                image_id=image.pk, kind=kind, checksum=checksum, scan_run=scan_run,
                storage_key=key, size_bytes=size, scanner_version=scanner_version,
            )
    except IntegrityError:
        # A concurrent writer stored the same content first.
        return ScanArtifact.objects.get(image_id=image.pk, kind=kind, checksum=checksum)


def store_report_artifact(image, kind, payload, *, scan_run=None, scanner_version='', touch=True):
    """Store ``payload`` as a compressed artifact of ``image`` and return the row."""
    pointer_field(kind)
    encoded = canonical_json_bytes(payload)
    checksum = hashlib.sha256(encoded).hexdigest()

    def write_file(key):
        return _save_new_file(key, ContentFile(_gzip_bytes(encoded)), checksum)

    return _upsert_artifact(
        image, kind, checksum, write_file,
        scan_run=scan_run, scanner_version=scanner_version, touch=touch,
    )


def store_image_report(image, kind, payload, *, scan_run=None, scanner_version=''):
    """Store a new report and make it the image's current one.

    Sets the pointer on ``image`` only; the caller saves it together with its
    other changes (``pointer_field(kind)`` in ``update_fields``) so a scan stage
    issues one UPDATE.
    """
    artifact = store_report_artifact(image, kind, payload, scan_run=scan_run, scanner_version=scanner_version)
    setattr(image, pointer_field(kind), artifact)
    return artifact


def copy_image_report(source_image, target_image, kind):
    """Give ``target_image`` the current ``kind`` report of ``source_image``.

    Copies the stored bytes (no JSON parsing) under the target's own key, so
    deleting or pruning one image never affects the other. Sets the target's
    pointer (not saved) and returns the artifact, or None (pointer cleared)
    when the source has no report.
    """
    field = pointer_field(kind)
    source = current_report_artifact(source_image, kind) if getattr(source_image, f'{field}_id', None) else None
    if source is None:
        setattr(target_image, field, None)
        return None
    current_id = getattr(target_image, f'{field}_id', None)
    if current_id:
        current = ScanArtifact.objects.filter(pk=current_id).only('checksum').first()
        if current is not None and current.checksum == source.checksum:
            return current

    def write_file(key):
        with default_storage.open(source.storage_key, 'rb') as raw:
            if is_compressed(source):
                return _save_new_file(key, File(raw, name=key), source.checksum)
            with tempfile.TemporaryFile() as spool:
                with gzip.GzipFile(fileobj=spool, mode='wb', compresslevel=6, mtime=0) as zipped:
                    shutil.copyfileobj(raw, zipped, _COPY_CHUNK)
                spool.seek(0)
                return _save_new_file(key, File(spool, name=key), source.checksum)

    artifact = _upsert_artifact(
        target_image, kind, source.checksum, write_file,
        scan_run=source.scan_run, scanner_version=source.scanner_version,
    )
    setattr(target_image, field, artifact)
    return artifact


def recompress_artifact(artifact):
    """Rewrite a legacy ``.json`` artifact as ``.json.gz`` in place.

    The new file is verified against the checksum before the row is switched
    and the old file deleted. Returns ``(old_size, new_size)``, or None when
    the artifact is already compressed.
    """
    if is_compressed(artifact):
        return None
    old_key = artifact.storage_key
    old_size = artifact.size_bytes
    new_key = artifact_storage_key(artifact.image_id, artifact.kind, artifact.checksum)
    digest = hashlib.sha256()
    with tempfile.TemporaryFile() as spool:
        with default_storage.open(old_key, 'rb') as raw, \
                gzip.GzipFile(fileobj=spool, mode='wb', compresslevel=6, mtime=0) as zipped:
            for chunk in iter(lambda: raw.read(_COPY_CHUNK), b''):
                digest.update(chunk)
                zipped.write(chunk)
        if artifact.checksum and digest.hexdigest() != artifact.checksum:
            raise ValueError(f'{old_key}: content does not match checksum {artifact.checksum}')
        spool.seek(0)
        new_size = _save_new_file(new_key, File(spool, name=new_key), digest.hexdigest())

    written = ScanArtifact(storage_key=new_key)
    if artifact_content_checksum(written) != digest.hexdigest():
        default_storage.delete(new_key)
        raise ValueError(f'{new_key}: compressed copy failed verification')
    ScanArtifact.objects.filter(pk=artifact.pk).update(storage_key=new_key, size_bytes=new_size)
    artifact.storage_key = new_key
    artifact.size_bytes = new_size
    default_storage.delete(old_key)
    return old_size, new_size


# ------------------------------------------------------------------ retention
def retention_count():
    keep = getattr(settings, 'SCAN_ARTIFACT_RETENTION', DEFAULT_RETENTION)
    return max(int(keep), 1)


def _protected_artifact_ids(image_ids):
    protected = set()
    for field in POINTER_FIELDS.values():
        protected.update(
            Image.objects.filter(pk__in=image_ids, **{f'{field}__isnull': False})
            .values_list(f'{field}_id', flat=True)
        )
    return protected


def prune_image_artifacts(image_id, *, keep=None, kinds=REPORT_KINDS):
    """Delete superseded artifacts of one image; keeps the newest ``keep`` per kind.

    The artifacts the image (or any image) currently points at are kept in
    addition. Files are removed after the row deletion commits (see
    ``core.signals``). Returns the number of artifacts deleted.
    """
    keep = retention_count() if keep is None else max(int(keep), 1)
    protected = _protected_artifact_ids([image_id])
    doomed = []
    for kind in kinds:
        ids = list(
            ScanArtifact.objects.filter(image_id=image_id, kind=kind)
            .order_by('-created_at', '-pk').values_list('pk', flat=True)
        )
        doomed.extend(pk for pk in ids[keep:] if pk not in protected)
    if not doomed:
        return 0
    referenced = set()
    for field in POINTER_FIELDS.values():
        referenced.update(Image.objects.filter(**{f'{field}__in': doomed}).values_list(f'{field}_id', flat=True))
    doomed = [pk for pk in doomed if pk not in referenced]
    deleted = 0
    for artifact in ScanArtifact.objects.filter(pk__in=doomed):
        artifact.delete()
        deleted += 1
    return deleted


def prune_superseded_artifacts(*, keep=None):
    """Prune every image that holds more than ``keep`` artifacts of a kind."""
    keep = retention_count() if keep is None else max(int(keep), 1)
    image_ids = {
        row['image_id']
        for row in ScanArtifact.objects.values('image_id', 'kind').annotate(total=Count('pk')).filter(total__gt=keep)
    }
    images = deleted = 0
    for image_id in sorted(image_ids, key=str):
        deleted += prune_image_artifacts(image_id, keep=keep)
        images += 1
    return {'images_checked': images, 'artifacts_deleted': deleted}


def delete_artifact_file(storage_key):
    """Remove a stored file unless another artifact row still references it."""
    if not storage_key or ScanArtifact.objects.filter(storage_key=storage_key).exists():
        return False
    try:
        default_storage.delete(storage_key)
    except OSError as exc:
        logger.warning('Could not delete scan artifact file %s: %s', storage_key, exc)
        return False
    return True
