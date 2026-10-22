"""Regression checks for automatic fixture selection without touching real keys."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from x509_fixture_manager import ensure_suite


class X509FixtureManagerTest(unittest.TestCase):
    def test_reuses_existing_suite_without_generating(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            older = root / 'artifacts/x509-20261021'
            newer = root / 'artifacts/x509-20261022'
            older.mkdir(parents=True)
            newer.mkdir(parents=True)
            with patch('x509_fixture_manager.suite_usable', side_effect=lambda path, ca: path == newer), \
                 patch('x509_fixture_manager.subprocess.run') as generate:
                selected, created = ensure_suite(root)
            self.assertEqual(selected, newer.resolve())
            self.assertFalse(created)
            generate.assert_not_called()

    def test_generates_new_directory_when_all_suites_expired(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = root / 'artifacts/x509-20261021'
            old.mkdir(parents=True)
            ca_key = root / 'host/certs/ca-key.pem'
            ca_key.parent.mkdir(parents=True)
            ca_key.write_bytes(b'test-only-placeholder')
            def fake_generate(command, **kwargs):
                Path(command[-1]).mkdir(parents=True)
                return type('Result', (), {'returncode': 0, 'stderr': '', 'stdout': ''})()
            with patch('x509_fixture_manager.suite_usable',
                       side_effect=lambda path, ca: path != old and path != root / 'host'), \
                 patch('x509_fixture_manager.subprocess.run', side_effect=fake_generate):
                selected, created = ensure_suite(root)
            self.assertTrue(created)
            self.assertTrue((selected / 'verification_certs').is_dir())
            self.assertTrue(old.is_dir())

    def test_explicit_invalid_suite_fails_without_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch('x509_fixture_manager.suite_usable', return_value=False), \
                 patch('x509_fixture_manager.subprocess.run') as generate:
                with self.assertRaisesRegex(ValueError, 'Selected --fixtures'):
                    ensure_suite(root, root / 'custom')
            generate.assert_not_called()


if __name__ == '__main__':
    unittest.main()
