import json
import subprocess
from unittest.mock import patch

from django.test import SimpleTestCase

from core.utils import acr, artifactory
from core.utils.docker_digest import digest_from_docker_pull

INSPECT = json.dumps([{'RepoDigests': ['repo.example/team/api@sha256:abc']}])


def fake_docker(local=False, pull_fails=False):
    calls = []

    def run(args, **kwargs):
        calls.append(args[1:])
        command = args[1:3]
        if command == ['image', 'inspect']:
            present = local or ['pull', args[-1]] in calls
            stdout = INSPECT if kwargs.get('text') else INSPECT.encode()
            if not present:
                if kwargs.get('check'):
                    raise subprocess.CalledProcessError(1, args)
                return subprocess.CompletedProcess(args, 1, b'', b'')
            return subprocess.CompletedProcess(args, 0, stdout, '')
        if args[1] == 'pull':
            if pull_fails:
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0, b'', b'')
        if args[1] == 'rmi':
            return subprocess.CompletedProcess(args, 0, b'', b'')
        raise AssertionError(args)

    return run, calls


class DockerDigestTests(SimpleTestCase):
    ref = 'repo.example/team/api:1'

    def test_removes_an_image_it_pulled(self):
        run, calls = fake_docker(local=False)
        with patch('core.utils.docker_digest.subprocess.run', side_effect=run):
            self.assertEqual(digest_from_docker_pull(self.ref), 'sha256:abc')
        self.assertIn(['pull', self.ref], calls)
        self.assertEqual(calls[-1], ['rmi', self.ref])

    def test_keeps_an_image_that_was_already_local(self):
        run, calls = fake_docker(local=True)
        with patch('core.utils.docker_digest.subprocess.run', side_effect=run):
            self.assertEqual(digest_from_docker_pull(self.ref), 'sha256:abc')
        self.assertNotIn(['pull', self.ref], calls)
        self.assertNotIn(['rmi', self.ref], calls)

    def test_failed_pull_returns_none_and_removes_nothing(self):
        run, calls = fake_docker(local=False, pull_fails=True)
        with patch('core.utils.docker_digest.subprocess.run', side_effect=run):
            self.assertIsNone(digest_from_docker_pull(self.ref))
        self.assertNotIn(['rmi', self.ref], calls)

    def test_registry_fallbacks_use_the_cleaning_lookup(self):
        with patch('core.utils.artifactory.digest_from_docker_pull', return_value='sha256:a') as lookup:
            self.assertEqual(artifactory._digest_from_docker_pull(self.ref), 'sha256:a')
            lookup.assert_called_once_with(self.ref)
        with patch('core.utils.acr.requests.get', side_effect=RuntimeError('down')), \
                patch('core.utils.acr.digest_from_docker_pull', return_value='sha256:b') as lookup:
            self.assertEqual(acr.get_acr_image_digest('https://r.azurecr.io', 'token', 'r.azurecr.io/api:1'), 'sha256:b')
            lookup.assert_called_once_with('r.azurecr.io/api:1')
