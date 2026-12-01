from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from core.models import Component, ComponentLocation, ComponentVersion, Image


class ImageComponentsEndpointTests(TestCase):
    """/api/images/{uuid}/components/ must not load every image sharing a version."""

    @classmethod
    def setUpTestData(cls):
        cls.image = Image.objects.create(name='registry.example.test/team/api:1.0.0')
        cls.others = [
            Image.objects.create(name=f'registry.example.test/team/other-{index}:1.0.0')
            for index in range(5)
        ]
        openssl = Component.objects.create(identity='pkg:deb/debian/openssl', name='openssl', type='deb')
        cls.shared = ComponentVersion.objects.create(
            component=openssl, version='3.0.0', purl='pkg:deb/debian/openssl@3.0.0',
        )
        cls.shared.images.add(cls.image, *cls.others)
        ComponentLocation.objects.create(
            component_version=cls.shared, image=cls.image, path='/usr/lib/libssl.so.3',
        )
        for other in cls.others:
            ComponentLocation.objects.create(
                component_version=cls.shared, image=other, path=f'/opt/{other.pk}/libssl.so.3',
            )

    def setUp(self):
        self.client = APIClient(SERVER_NAME='localhost')
        self.client.force_authenticate(get_user_model().objects.create_user(username='viewer', password='pw-test'))

    def test_lists_only_this_images_locations_and_counts_sharing_images(self):
        response = self.client.get(f'/api/images/{self.image.uuid}/components/', {'page_size': 1000})

        self.assertEqual(response.status_code, 200)
        [row] = response.json()['results']
        self.assertEqual(row['uuid'], str(self.shared.uuid))
        self.assertEqual([location['path'] for location in row['locations']], ['/usr/lib/libssl.so.3'])
        self.assertEqual(row['used_count'], 6)
        self.assertNotIn('images', row)

    def test_search_filters_components_not_the_image_lookup(self):
        url = f'/api/images/{self.image.uuid}/components/'

        found = self.client.get(url, {'search': 'openssl'})
        missing = self.client.get(url, {'search': 'aspnetcore'})

        self.assertEqual(found.status_code, 200)
        self.assertEqual(found.json()['count'], 1)
        self.assertEqual(missing.status_code, 200)
        self.assertEqual(missing.json()['count'], 0)
        self.assertEqual(self.client.get(f'/api/images/{self.image.uuid}/', {'search': 'nomatch'}).status_code, 200)

    def test_query_count_does_not_grow_with_sharing_images(self):
        url = f'/api/images/{self.image.uuid}/components/'
        self.client.get(url)  # warm per-process caches (auth, content types)
        with CaptureQueriesContext(connection) as baseline:
            self.client.get(url)

        for index in range(20):
            extra = Image.objects.create(name=f'registry.example.test/team/extra-{index}:1.0.0')
            self.shared.images.add(extra)
            ComponentLocation.objects.create(component_version=self.shared, image=extra, path=f'/x/{index}')

        with self.assertNumQueries(len(baseline.captured_queries)):
            response = self.client.get(url)
        self.assertEqual(response.json()['results'][0]['used_count'], 26)
        self.assertEqual(len(response.json()['results'][0]['locations']), 1)
