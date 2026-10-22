"""Read-only Docker preflight tests; no Docker command is executed."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from docker_preflight import require_local_image
from scenario_menu import main


class DockerPreflightTests(unittest.TestCase):
    def test_checks_daemon_then_requested_local_image(self):
        identity = 'sha256:' + 'a' * 64
        with patch('docker_preflight.shutil.which', return_value='/usr/bin/docker'), \
             patch('docker_preflight.subprocess.run', side_effect=(
                 SimpleNamespace(returncode=0, stdout='28.0.0\n'),
                 SimpleNamespace(returncode=0, stdout=identity + '\n'))) as run:
            self.assertEqual(require_local_image('mt-tls-lab:local'), identity)
        self.assertEqual(run.call_args_list[0].args[0][:2], ['docker', 'info'])
        self.assertEqual(run.call_args_list[1].args[0],
                         ['docker', 'image', 'inspect', '--format', '{{.Id}}',
                          'mt-tls-lab:local'])

    def test_missing_cli_daemon_image_and_invalid_identity_fail_closed(self):
        with patch('docker_preflight.shutil.which', return_value=None), \
             patch('docker_preflight.subprocess.run') as run:
            with self.assertRaisesRegex(ValueError, 'CLI is unavailable'):
                require_local_image('image')
            run.assert_not_called()
        for responses, error in (
            ((SimpleNamespace(returncode=1, stdout=''),), 'daemon is unavailable'),
            ((SimpleNamespace(returncode=0, stdout='28.0.0'),
              SimpleNamespace(returncode=1, stdout='')), 'image is unavailable'),
            ((SimpleNamespace(returncode=0, stdout='28.0.0'),
              SimpleNamespace(returncode=0, stdout='not-a-digest')), 'invalid image identity')):
            with self.subTest(error=error):
                with patch('docker_preflight.shutil.which', return_value='/usr/bin/docker'), \
                     patch('docker_preflight.subprocess.run', side_effect=responses):
                    with self.assertRaisesRegex(ValueError, error):
                        require_local_image('image')

    def test_menu_checks_before_serial_or_artifact_creation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(sys, 'argv', ['stm32-lab']), \
                 patch('scenario_menu.ROOT', root), \
                 patch('scenario_menu.require_local_image',
                       side_effect=ValueError('Required local Docker image is unavailable')):
                with redirect_stderr(StringIO()):
                    self.assertEqual(main(), 1)
            self.assertFalse((root / 'artifacts').exists())

    def test_reset_cli_does_not_require_docker_or_board(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = root / 'artifacts'
            artifacts.mkdir()
            (artifacts / 'old.json').write_text('{}')
            with patch.object(sys, 'argv', ['stm32-lab', '--reset-artifacts']), \
                 patch('scenario_menu.ROOT', root), \
                 patch('scenario_menu.require_local_image') as docker_check, \
                 patch('scenario_menu.ask', return_value='DELETE ARTIFACTS'):
                with redirect_stdout(StringIO()):
                    self.assertEqual(main(), 0)
            docker_check.assert_not_called()
            self.assertFalse((artifacts / 'old.json').exists())


if __name__ == '__main__':
    unittest.main()
