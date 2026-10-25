"""Prepared discovery tests; no board, meter, Docker or TLS access."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from automatic_sync import latest_compatible


class DiscoveryTests(unittest.TestCase):
    def test_latest_compatible_ignores_invalid_and_wrong_identity(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            for stamp in ('20260101','20260102','20260103'):
                (root/('sync-'+stamp)).mkdir()
                (root/('sync-'+stamp)/'calibration.json').write_text('{}')
            def load(source,rate):
                if '20260103' in str(source):raise ValueError('bad hash')
                return dict(source=source),b'{}'
            def validate(adjustment,power,referenced):
                if '20260102' in str(adjustment['source']):raise ValueError('other meter')
            with patch('automatic_sync.load_adjustment',side_effect=load), \
                    patch('automatic_sync.validate_capture',side_effect=validate):
                chosen=latest_compatible(root,20000,{},True)
            self.assertEqual(chosen.parent.name,'sync-20260101')

    def test_no_candidate_returns_none(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertIsNone(latest_compatible(Path(folder),20000,{},True))
