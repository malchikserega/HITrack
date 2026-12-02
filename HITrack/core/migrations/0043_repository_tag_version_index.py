from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models
from django.db.models.functions import Collate, Lower


# Keep the numeric part of the former Python ordering: four number groups,
# padded with zero, and only parse tags that start with a digit.
CREATE_VERSION_FUNCTION = """
CREATE OR REPLACE FUNCTION hitrack_tag_version_parts(tag text)
RETURNS numeric[] LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT CASE WHEN tag ~ '^[0-9]' THEN
        (SELECT ARRAY(
            SELECT (part[1])::numeric
            FROM regexp_matches(tag, '([0-9]+)', 'g') WITH ORDINALITY AS parts(part, position)
            ORDER BY position
            LIMIT 4
        ) || ARRAY[0, 0, 0, 0]::numeric[])[1:4]
    ELSE ARRAY[0, 0, 0, 0]::numeric[] END
$$;
"""


class Migration(migrations.Migration):
    atomic = False
    dependencies = [('core', '0042_report_jobs_dashboard_snapshot')]
    operations = [
        migrations.RunSQL(
            CREATE_VERSION_FUNCTION,
            reverse_sql='DROP FUNCTION hitrack_tag_version_parts(text);',
        ),
        AddIndexConcurrently(
            model_name='repositorytag',
            index=models.Index(
                'repository', models.Func('tag', function='hitrack_tag_version_parts'),
                Collate(Lower('tag'), 'C'), 'uuid', name='core_repotag_version_idx',
            ),
        ),
    ]
