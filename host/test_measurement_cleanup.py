"""Prepared cleanup checks. No real repository artifacts are deleted."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import reset_measurement_menu as menu


class CleanupTests(unittest.TestCase):
    def test_confirmed_cleanup_keeps_lock_and_external_symlink_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            artifacts = root / 'artifacts'
            artifacts.mkdir()
            external = root / 'host'
            external.mkdir()
            protected = external / 'certificate.pem'
            protected.write_text('preserved')
            (artifacts / 'pcap').symlink_to(external, target_is_directory=True)
            preserved = ('calibration', 'signature-fixtures', 'x509-chains', 'signature-build', 'image', 'power-control')
            for name in preserved:
                folder = artifacts / name
                folder.mkdir()
                (folder / 'keep.txt').write_text('preserved')
            (artifacts / 'signature-provisioning.json').write_text('{}')
            (artifacts / 'results').mkdir()
            (artifacts / 'results/sample.json').write_text('{}')
            lock_path = artifacts / 'scenario-menu.lock'
            with lock_path.open('a') as lock, patch.object(menu, 'ROOT', root), \
                    patch.object(menu, 'ask', return_value='CLEAN'):
                inode = lock_path.stat().st_ino
                self.assertTrue(menu.clean_artifacts(artifacts, lock))
                self.assertEqual(lock_path.stat().st_ino, inode)
            self.assertFalse((artifacts / 'results').exists())
            self.assertFalse((artifacts / 'pcap').is_symlink())
            for name in preserved:
                self.assertEqual((artifacts / name / 'keep.txt').read_text(), 'preserved')
            self.assertEqual((artifacts / 'signature-provisioning.json').read_text(), '{}')
            self.assertEqual(protected.read_text(), 'preserved')

    def test_cancellation_and_outside_scope_delete_nothing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            artifacts = root / 'artifacts'
            artifacts.mkdir()
            (artifacts / 'results').mkdir()
            sample = artifacts / 'results/sample.log'
            sample.write_text('preserved')
            with (artifacts / 'scenario-menu.lock').open('a') as lock, \
                    patch.object(menu, 'ROOT', root), patch.object(menu, 'ask', return_value=''):
                self.assertFalse(menu.clean_artifacts(artifacts, lock))
                with self.assertRaises(ValueError):
                    menu.clean_artifacts(root, lock)
            self.assertEqual(sample.read_text(), 'preserved')


if __name__ == '__main__':
    unittest.main()
