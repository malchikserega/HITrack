from django.db.models import Func
from django.db.models.functions import Collate, Lower


def tag_version_order():
    return (
        Func('tag', function='hitrack_tag_version_parts'),
        Collate(Lower('tag'), 'C'),
    )
