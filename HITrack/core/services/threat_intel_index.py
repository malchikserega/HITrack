"""Facts taken from Grype output that threat-intel matching relies on.

* Vulnerability aliases (``relatedVulnerabilities``): CISA KEV names a CVE,
  while Grype often reports the GitHub advisory for the same flaw in a
  language package. Without the alias the KEV entry never matches.
* The build time of the Grype database behind an image's findings: an image
  matched against a database older than an advisory cannot show it, so it is
  a candidate for a targeted re-match.
"""
from datetime import datetime

from django.utils.dateparse import parse_datetime


def grype_db_built(scan_results) -> datetime | None:
    """Return the build time of the Grype DB used for ``scan_results``."""
    descriptor = (scan_results or {}).get('descriptor') or {}
    database = descriptor.get('db') or {}
    for value in ((database.get('status') or {}).get('built'), database.get('built')):
        if value:
            parsed = parse_datetime(str(value))
            if parsed:
                return parsed
    return None


def alias_pairs(matches) -> set[tuple[str, str]]:
    """Return ``{(vulnerability_id, ALIAS)}`` from Grype matches, excluding self-references."""
    pairs = set()
    for match in matches or []:
        vulnerability_id = ((match or {}).get('vulnerability') or {}).get('id')
        if not vulnerability_id:
            continue
        for related in match.get('relatedVulnerabilities') or []:
            alias = str((related or {}).get('id') or '').strip().upper()
            if alias and alias != vulnerability_id.upper():
                pairs.add((vulnerability_id, alias))
    return pairs


def record_vulnerability_aliases(matches, vulnerabilities_by_id=None) -> int:
    """Store the aliases found in Grype matches. Returns the number of pairs offered."""
    from core.models import Vulnerability, VulnerabilityAlias

    pairs = alias_pairs(matches)
    if not pairs:
        return 0
    known = dict(vulnerabilities_by_id or {})
    missing = {vulnerability_id for vulnerability_id, _ in pairs if vulnerability_id not in known}
    if missing:
        known.update({
            vulnerability.vulnerability_id: vulnerability
            for vulnerability in Vulnerability.objects.filter(vulnerability_id__in=missing)
        })
    rows = [
        VulnerabilityAlias(vulnerability=known[vulnerability_id], alias=alias)
        for vulnerability_id, alias in sorted(pairs)
        if vulnerability_id in known
    ]
    VulnerabilityAlias.objects.bulk_create(rows, ignore_conflicts=True, batch_size=500)
    return len(rows)
