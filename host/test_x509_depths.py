"""Prepared offline contracts for immutable chain selection."""
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from x509_depths import ensure_depth, checked_manifest


class ChainFixtureTests(unittest.TestCase):
    def test_d2_reuses_original_without_generation(self):
        source=Path('/original/profile-00')
        with patch('x509_depths.execute_container',side_effect=AssertionError('D2 must not generate')):
            self.assertEqual(ensure_depth(SimpleNamespace(),Path('/unused'),source,2),(source/'x509',None))

    def test_cached_depth_requires_same_source_and_unchanged_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);file=root/'intermediates.pem';file.write_bytes(b'public chain')
            manifest=dict(source_profile_sha256='source',files={'intermediates.pem':hashlib.sha256(file.read_bytes()).hexdigest()})
            (root/'manifest.json').write_text(json.dumps(manifest))
            self.assertEqual(checked_manifest(root,'source'),manifest)
            with self.assertRaises(ValueError):checked_manifest(root,'other')
            file.write_bytes(b'changed')
            with self.assertRaises(ValueError):checked_manifest(root,'source')
