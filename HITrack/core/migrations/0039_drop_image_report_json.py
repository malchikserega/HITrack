from django.db import migrations

# kind -> (legacy JSON column, pointer column)
REPORT_COLUMNS = {
    'SBOM': ('sbom_data', 'sbom_artifact_id'),
    'Grype': ('grype_data', 'grype_artifact_id'),
}


def unexported_report_counts(connection):
    """``{kind: images}`` holding a report in core_image without a stored artifact.

    The export command links an image to its artifact only after writing it, so
    a report column without a pointer is a report that would be lost. Only
    null-ness is tested: the JSON itself is never read.
    """
    with connection.cursor() as cursor:
        present = {column.name for column in connection.introspection.get_table_description(cursor, 'core_image')}
        counts = {}
        for kind, (report_column, pointer_column) in REPORT_COLUMNS.items():
            if report_column not in present:
                continue
            cursor.execute(
                f'SELECT count(*) FROM core_image WHERE {report_column} IS NOT NULL AND {pointer_column} IS NULL'
            )
            counts[kind] = cursor.fetchone()[0]
    return counts


def refuse_if_reports_not_exported(apps, schema_editor):
    counts = unexported_report_counts(schema_editor.connection)
    missing = {kind: count for kind, count in counts.items() if count}
    if missing:
        detail = ', '.join(f'{count} {kind}' for kind, count in missing.items())
        raise RuntimeError(
            f'Refusing to drop core_image.sbom_data/grype_data: {detail} report(s) are stored only '
            'in those columns. Run "python manage.py export_image_reports_to_artifacts", then '
            '"python manage.py export_image_reports_to_artifacts --verify", and migrate again.'
        )


class Migration(migrations.Migration):
    """Step (b): drop the report JSON columns once every report is an artifact.

    Dropping a column does not return its space to the OS; see "Scan reports moved
    out of the database" in docs/operations.md for the VACUUM FULL that does.
    """

    dependencies = [
        ('core', '0038_image_report_artifacts'),
    ]

    operations = [
        migrations.RunPython(refuse_if_reports_not_exported, migrations.RunPython.noop),
        migrations.RemoveField(model_name='image', name='sbom_data'),
        migrations.RemoveField(model_name='image', name='grype_data'),
    ]
