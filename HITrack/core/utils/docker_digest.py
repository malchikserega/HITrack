"""Resolve an image digest through the local Docker daemon."""

import json
import logging
import subprocess
from typing import Optional

logger = logging.getLogger(__name__)


def _is_local(image_ref: str) -> bool:
    return subprocess.run(
        ["docker", "image", "inspect", image_ref], capture_output=True, check=False,
    ).returncode == 0


def digest_from_docker_pull(image_ref: str) -> Optional[str]:
    """Pull the image to read its repository digest, without invoking a shell.

    An image this lookup pulled is removed again. Otherwise it stays in the
    daemon, and the SBOM scan later treats it as a locally built image and
    never cleans it up, so every looked-up image accumulates on disk.
    """
    pulled = False
    try:
        if not _is_local(image_ref):
            subprocess.run(["docker", "pull", image_ref], capture_output=True, check=True)
            pulled = True
        result = subprocess.run(
            ["docker", "image", "inspect", image_ref],
            capture_output=True,
            check=True,
            text=True,
        )
        inspect_data = json.loads(result.stdout)
        repo_digests = inspect_data[0].get('RepoDigests', []) if inspect_data else []
        return repo_digests[0].split('@', 1)[1] if repo_digests and '@' in repo_digests[0] else None
    except Exception as exc:
        logger.warning("Docker digest fallback failed for %s: %s", image_ref, exc)
        return None
    finally:
        if pulled:
            removed = subprocess.run(["docker", "rmi", image_ref], capture_output=True, check=False)
            if removed.returncode != 0:
                logger.warning(
                    "Could not remove %s after digest lookup: %s",
                    image_ref, removed.stderr.decode(errors='replace').strip(),
                )
