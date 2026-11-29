"""Reference copy of the dashboard risk rankings before the bounded-scan rewrite.

It runs one SQL aggregate per asset type across vulnerabilities, images, tags
and releases; tests compare the current implementation against it.
"""
from django.db import models
from django.db.models import Count, Max

from core.utils.analytics import (
    _fix_priority_case,
    calculate_weighted_risk_score,
    get_fixability_category_from_priority,
    get_severity_rank,
)


def _aggregate_asset_rows(rows, asset_type: str, name_builder):
    assets = {}
    for row in rows:
        asset_uuid = str(row['asset_uuid'])
        asset = assets.setdefault(
            asset_uuid,
            {
                'uuid': asset_uuid,
                'name': name_builder(row),
                'asset_type': asset_type,
                'weighted_risk_score': 0.0,
                'unique_vulnerabilities': 0,
                'critical_vulnerabilities': 0,
                'kev_vulnerabilities': 0,
            },
        )
        fixability_category = get_fixability_category_from_priority(row['max_fix_priority'] or 0)
        risk_score = calculate_weighted_risk_score(
            severity=row['vulnerability__severity'],
            epss=row['vulnerability__epss'],
            cisa_kev=bool(row['vulnerability__details__cisa_kev_known_exploited']),
            exploit_available=bool(row['vulnerability__details__exploit_available']),
            ransomware=row['vulnerability__details__cisa_kev_ransomware_use'] == 'Known',
            currently_present=True,
            not_fixable=fixability_category != 'fixable_now',
        )
        asset['weighted_risk_score'] += risk_score
        asset['unique_vulnerabilities'] += 1
        if row['vulnerability__severity'] == 'CRITICAL':
            asset['critical_vulnerabilities'] += 1
        if row['vulnerability__details__cisa_kev_known_exploited']:
            asset['kev_vulnerabilities'] += 1

    ranked_assets = list(assets.values())
    for asset in ranked_assets:
        asset['weighted_risk_score'] = round(asset['weighted_risk_score'], 2)
    ranked_assets.sort(
        key=lambda asset: (
            -asset['weighted_risk_score'],
            -asset['critical_vulnerabilities'],
            -asset['unique_vulnerabilities'],
            asset['name'],
        )
    )
    return ranked_assets


def legacy_dashboard_risk_rankings(limit: int = 5):
    from core.models import ComponentVersionVulnerability

    base_queryset = ComponentVersionVulnerability.objects.filter(
        component_version__images__scan_status='success',
    )

    vulnerability_rows = base_queryset.values(
        'vulnerability__uuid',
        'vulnerability__vulnerability_id',
        'vulnerability__severity',
        'vulnerability__epss',
        'vulnerability__details__cisa_kev_known_exploited',
        'vulnerability__details__exploit_available',
        'vulnerability__details__cisa_kev_ransomware_use',
    ).annotate(
        max_fix_priority=Max(_fix_priority_case()),
        active_images_count=Count('component_version__images', distinct=True),
    )

    vulnerability_rankings = []
    for row in vulnerability_rows:
        fixability_category = get_fixability_category_from_priority(row['max_fix_priority'] or 0)
        vulnerability_rankings.append({
            'uuid': str(row['vulnerability__uuid']),
            'name': row['vulnerability__vulnerability_id'],
            'asset_type': 'vulnerability',
            'weighted_risk_score': calculate_weighted_risk_score(
                severity=row['vulnerability__severity'],
                epss=row['vulnerability__epss'],
                cisa_kev=bool(row['vulnerability__details__cisa_kev_known_exploited']),
                exploit_available=bool(row['vulnerability__details__exploit_available']),
                ransomware=row['vulnerability__details__cisa_kev_ransomware_use'] == 'Known',
                currently_present=(row['active_images_count'] or 0) > 0,
                not_fixable=fixability_category != 'fixable_now',
            ),
            'severity': row['vulnerability__severity'],
            'currently_present': (row['active_images_count'] or 0) > 0,
        })
    vulnerability_rankings.sort(
        key=lambda item: (-item['weighted_risk_score'], -get_severity_rank(item['severity']), item['name'])
    )

    repository_rows = base_queryset.annotate(
        asset_uuid=models.F('component_version__images__repository_tags__repository__uuid'),
        repository_name=models.F('component_version__images__repository_tags__repository__name'),
        vulnerability_severity=models.F('vulnerability__severity'),
        vulnerability_epss=models.F('vulnerability__epss'),
        vulnerability_kev=models.F('vulnerability__details__cisa_kev_known_exploited'),
        vulnerability_exploit=models.F('vulnerability__details__exploit_available'),
        vulnerability_ransomware=models.F('vulnerability__details__cisa_kev_ransomware_use'),
    ).exclude(
        asset_uuid__isnull=True,
    ).values(
        'asset_uuid',
        'repository_name',
        'vulnerability__uuid',
        'vulnerability_severity',
        'vulnerability_epss',
        'vulnerability_kev',
        'vulnerability_exploit',
        'vulnerability_ransomware',
    ).annotate(
        max_fix_priority=Max(_fix_priority_case()),
    )

    tag_rows = base_queryset.annotate(
        asset_uuid=models.F('component_version__images__repository_tags__uuid'),
        repository_name=models.F('component_version__images__repository_tags__repository__name'),
        tag_name=models.F('component_version__images__repository_tags__tag'),
        vulnerability_severity=models.F('vulnerability__severity'),
        vulnerability_epss=models.F('vulnerability__epss'),
        vulnerability_kev=models.F('vulnerability__details__cisa_kev_known_exploited'),
        vulnerability_exploit=models.F('vulnerability__details__exploit_available'),
        vulnerability_ransomware=models.F('vulnerability__details__cisa_kev_ransomware_use'),
    ).exclude(
        asset_uuid__isnull=True,
    ).values(
        'asset_uuid',
        'repository_name',
        'tag_name',
        'vulnerability__uuid',
        'vulnerability_severity',
        'vulnerability_epss',
        'vulnerability_kev',
        'vulnerability_exploit',
        'vulnerability_ransomware',
    ).annotate(
        max_fix_priority=Max(_fix_priority_case()),
    )

    image_rows = base_queryset.annotate(
        asset_uuid=models.F('component_version__images__uuid'),
        image_name=models.F('component_version__images__name'),
        vulnerability_severity=models.F('vulnerability__severity'),
        vulnerability_epss=models.F('vulnerability__epss'),
        vulnerability_kev=models.F('vulnerability__details__cisa_kev_known_exploited'),
        vulnerability_exploit=models.F('vulnerability__details__exploit_available'),
        vulnerability_ransomware=models.F('vulnerability__details__cisa_kev_ransomware_use'),
    ).exclude(
        asset_uuid__isnull=True,
    ).values(
        'asset_uuid',
        'image_name',
        'vulnerability__uuid',
        'vulnerability_severity',
        'vulnerability_epss',
        'vulnerability_kev',
        'vulnerability_exploit',
        'vulnerability_ransomware',
    ).annotate(
        max_fix_priority=Max(_fix_priority_case()),
    )

    release_rows = base_queryset.annotate(
        asset_uuid=models.F('component_version__images__repository_tags__releases__release__uuid'),
        release_name=models.F('component_version__images__repository_tags__releases__release__name'),
        vulnerability_severity=models.F('vulnerability__severity'),
        vulnerability_epss=models.F('vulnerability__epss'),
        vulnerability_kev=models.F('vulnerability__details__cisa_kev_known_exploited'),
        vulnerability_exploit=models.F('vulnerability__details__exploit_available'),
        vulnerability_ransomware=models.F('vulnerability__details__cisa_kev_ransomware_use'),
    ).exclude(
        asset_uuid__isnull=True,
    ).values(
        'asset_uuid',
        'release_name',
        'vulnerability__uuid',
        'vulnerability_severity',
        'vulnerability_epss',
        'vulnerability_kev',
        'vulnerability_exploit',
        'vulnerability_ransomware',
    ).annotate(
        max_fix_priority=Max(_fix_priority_case()),
    )

    def normalize_asset_rows(raw_rows):
        normalized = []
        for row in raw_rows:
            normalized.append({
                'asset_uuid': row['asset_uuid'],
                'max_fix_priority': row['max_fix_priority'],
                'vulnerability__severity': row.get('vulnerability_severity'),
                'vulnerability__epss': row.get('vulnerability_epss'),
                'vulnerability__details__cisa_kev_known_exploited': row.get('vulnerability_kev'),
                'vulnerability__details__exploit_available': row.get('vulnerability_exploit'),
                'vulnerability__details__cisa_kev_ransomware_use': row.get('vulnerability_ransomware'),
                **row,
            })
        return normalized

    repositories = _aggregate_asset_rows(
        normalize_asset_rows(repository_rows),
        'repository',
        lambda row: row['repository_name'],
    )[:limit]
    tags = _aggregate_asset_rows(
        normalize_asset_rows(tag_rows),
        'repository_tag',
        lambda row: f"{row['repository_name']}:{row['tag_name']}",
    )[:limit]
    images = _aggregate_asset_rows(
        normalize_asset_rows(image_rows),
        'image',
        lambda row: row['image_name'],
    )[:limit]
    releases = _aggregate_asset_rows(
        normalize_asset_rows(release_rows),
        'release',
        lambda row: row['release_name'],
    )[:limit]

    return {
        'vulnerabilities': vulnerability_rankings[:limit],
        'repositories': repositories,
        'tags': tags,
        'images': images,
        'releases': releases,
    }


