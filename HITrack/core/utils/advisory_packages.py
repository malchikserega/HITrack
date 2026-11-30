"""Match advisory package names against the component inventory.

Advisory feeds label packages as ``<Ecosystem>/<name>`` (OSV, e.g.
``npm/@scope/pkg``, ``Maven/org.example:lib``, ``Debian:12/openssh``) or as a
bare name next to an entry-level ``ecosystem`` (GitHub). Components carry a
version-less PURL in ``Component.identity`` (``pkg:npm/%40scope/pkg``); rows
created before PURLs were recorded only have ``Component.type``.

Used for advisories a vulnerability scanner cannot match by ID (malicious
packages) and to pick the images worth re-matching when new intel arrives.
"""
import re
from dataclasses import dataclass

from django.db.models import Q
from django.db.models.functions import Lower

from core.models import ComponentVersion

# OSV / GitHub ecosystem names -> PURL type.
ECOSYSTEM_PURL_TYPES = {
    'npm': 'npm',
    'pypi': 'pypi', 'pip': 'pypi', 'python': 'pypi',
    'maven': 'maven', 'java': 'maven',
    'go': 'golang', 'golang': 'golang',
    'crates.io': 'cargo', 'cargo': 'cargo', 'rust': 'cargo',
    'rubygems': 'gem', 'ruby': 'gem', 'gem': 'gem',
    'nuget': 'nuget', 'dotnet': 'nuget',
    'packagist': 'composer', 'composer': 'composer', 'php': 'composer',
    'pub': 'pub', 'hex': 'hex', 'swifturl': 'swift', 'cran': 'cran',
    'github actions': 'github', 'actions': 'github',
    'debian': 'deb', 'ubuntu': 'deb',
    'alpine': 'apk', 'wolfi': 'apk', 'chainguard': 'apk',
    'red hat': 'rpm', 'redhat': 'rpm', 'rocky linux': 'rpm', 'almalinux': 'rpm',
    'suse': 'rpm', 'opensuse': 'rpm', 'mageia': 'rpm', 'photon os': 'rpm', 'azure linux': 'rpm',
}

# PURL type -> legacy Component.type values written by Syft/Grype.
PURL_TYPE_COMPONENT_TYPES = {
    'npm': {'npm'},
    'pypi': {'python'},
    'maven': {'java-archive', 'jenkins-plugin'},
    'golang': {'go-module'},
    'cargo': {'rust-crate'},
    'gem': {'gem'},
    'nuget': {'dotnet'},
    'composer': {'php-composer'},
    'deb': {'deb'},
    'apk': {'apk'},
    'rpm': {'rpm'},
    'github': {'github-action', 'github-action-workflow'},
}


@dataclass(frozen=True)
class PackageSpec:
    purl_type: str | None
    name: str
    namespace: str | None = None  # Maven group id

    @property
    def label(self):
        name = f'{self.namespace}:{self.name}' if self.namespace else self.name
        return f'{self.purl_type}/{name}' if self.purl_type else name


# OSV ecosystems for third-party rebuilds of upstream packages (e.g. "Root:Debian:12").
# Their advisories describe the vendor's own builds, so an upstream package with the same
# name is not evidence that the advisory applies.
VENDOR_REBUILD_ECOSYSTEMS = frozenset({'root', 'echo', 'minimos', 'bellsoft hardened containers'})


def is_vendor_rebuild_ecosystem(value) -> bool:
    head = str(value or '').split(':', 1)[0].strip().casefold()
    return head in VENDOR_REBUILD_ECOSYSTEMS


def _ecosystem_purl_type(value):
    if not value or is_vendor_rebuild_ecosystem(value):
        return None
    tokens = [token.strip() for token in str(value).split(':') if token.strip()]
    return ECOSYSTEM_PURL_TYPES.get(tokens[0].casefold()) if tokens else None


def _spec(purl_type, name):
    name = name.strip()
    if not name:
        return None
    if purl_type == 'maven' and ':' in name:
        group, _, artifact = name.rpartition(':')
        return PackageSpec('maven', artifact, group)
    return PackageSpec(purl_type, name)


def parse_advisory_packages(entry) -> list[PackageSpec]:
    """Return the distinct packages an advisory entry names. Packages from vendor
    rebuild ecosystems are skipped (see VENDOR_REBUILD_ECOSYSTEMS)."""
    if is_vendor_rebuild_ecosystem(entry.get('ecosystem')):
        return []
    entry_type = _ecosystem_purl_type(entry.get('ecosystem'))
    specs = []
    for label in entry.get('packages') or []:
        label = str(label or '').strip()
        if not label:
            continue
        head, slash, rest = label.partition('/')
        if slash and is_vendor_rebuild_ecosystem(head):
            continue
        prefixed_type = _ecosystem_purl_type(head) if slash else None
        spec = _spec(prefixed_type, rest) if prefixed_type else _spec(entry_type, label)
        if spec and spec not in specs:
            specs.append(spec)
    return specs


def normalize_package_name(purl_type, name):
    name = str(name or '').casefold()
    if purl_type == 'pypi':
        return re.sub(r'[-_.]+', '-', name)
    return name


def _name_variants(spec):
    name = spec.name.casefold()
    if spec.purl_type != 'pypi':
        return {name}
    base = normalize_package_name('pypi', name)
    return {base, base.replace('-', '_'), base.replace('-', '.'), name}


def _ecosystem_matches(spec, identity, component_type):
    if not spec.purl_type:
        return True
    if identity and identity.startswith('pkg:'):
        if not identity.startswith(f'pkg:{spec.purl_type}/'):
            return False
        if spec.namespace:
            return identity.casefold() == f'pkg:maven/{spec.namespace}/{spec.name}'.casefold()
        return True
    return component_type in PURL_TYPE_COMPONENT_TYPES.get(spec.purl_type, {spec.purl_type})


def find_packages_in_images(specs, images):
    """Return ``{spec: [component version row, ...]}`` for specs found in ``images``.

    Rows: component_version_uuid, name, version, ecosystem, purl, images (names).
    The name match is exact (PyPI-normalized); the ecosystem must agree.
    """
    specs = [spec for spec in specs if spec and spec.name]
    if not specs:
        return {}
    variants = set().union(*(_name_variants(spec) for spec in specs))
    rows = ComponentVersion.objects.annotate(
        lowered_name=Lower('component__name'),
    ).filter(
        lowered_name__in=variants,
        images__in=images.values('pk'),
    ).values(
        'uuid', 'version', 'purl', 'component__name', 'component__type',
        'component__identity', 'images__name',
    )

    versions = {}
    for row in rows:
        key = row['uuid']
        item = versions.setdefault(key, {
            'component_version_uuid': str(row['uuid']),
            'name': row['component__name'],
            'version': row['version'],
            'ecosystem': row['component__type'] or 'unknown',
            'purl': row['purl'],
            '_identity': row['component__identity'] or '',
            'images': set(),
        })
        if row['images__name']:
            item['images'].add(row['images__name'])

    found = {}
    for spec in specs:
        spec_name = normalize_package_name(spec.purl_type, spec.name)
        hits = [
            item for item in versions.values()
            if normalize_package_name(spec.purl_type, item['name']) == spec_name
            and _ecosystem_matches(spec, item['_identity'], item['ecosystem'])
        ]
        if hits:
            found[spec] = hits
    return found


def find_component_versions_by_names(names):
    """Loose lookup for re-match targeting: component name or OS source package.

    Matches ``Component.name`` case-insensitively, and OS packages whose PURL
    names the source package (``upstream=openssh`` for ``openssh-client``).
    Over-selection only costs a re-match, so ecosystems are ignored.
    """
    names = {str(name).strip().casefold() for name in names if name and str(name).strip()}
    if not names:
        return ComponentVersion.objects.none()
    upstream = '|'.join(re.escape(name) for name in sorted(names))
    return ComponentVersion.objects.annotate(
        lowered_name=Lower('component__name'),
    ).filter(
        Q(lowered_name__in=names)
        | Q(purl__iregex=rf'[?&]upstream=({upstream})([-%@&]|$)')
    )


def osv_affected_versions(advisory, spec):
    """Return (explicit versions, affects_all_versions) for ``spec`` in an OSV record."""
    explicit = set()
    affects_all = False
    wanted = normalize_package_name(spec.purl_type, spec.name)
    for affected in (advisory or {}).get('affected') or []:
        package = affected.get('package') or {}
        name = str(package.get('name') or '')
        if spec.namespace and ':' in name:
            group, _, name = name.rpartition(':')
            if group.casefold() != spec.namespace.casefold():
                continue
        if normalize_package_name(spec.purl_type, name) != wanted:
            continue
        explicit.update(str(version) for version in affected.get('versions') or [])
        for range_ in affected.get('ranges') or []:
            events = range_.get('events') or []
            introduced_zero = any(event.get('introduced') == '0' for event in events)
            bounded = any('fixed' in event or 'last_affected' in event or 'limit' in event for event in events)
            if introduced_zero and not bounded:
                affects_all = True
    return explicit, affects_all
