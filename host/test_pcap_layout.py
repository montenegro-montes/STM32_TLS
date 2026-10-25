"""Historical PCAP indexing must leave original captures intact."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pcap_layout import capture_directory, campaign_attempt_id, index_legacy_pcaps, link_attempt_keylog


class PcapLayoutTest(unittest.TestCase):
    def test_analyzer_finds_phase_named_host_record_automatically(self):
        from tls_pcap_analyzer import resolve_record_path
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cid = 'ab'*8
            identity = campaign_attempt_id(cid, 2, 1)
            directory = capture_directory(root/'artifacts', cid)
            record = root/'artifacts/measurement'/('campaign-'+cid)/(identity+'-host.json')
            record.parent.mkdir(parents=True)
            record.write_text('{}')
            with patch('tls_pcap_analyzer.ROOT', root):
                self.assertEqual(resolve_record_path(directory/(identity+'.pcap'), None), record)

    def test_campaign_directory_and_keylogs_stay_together(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            keylog = artifacts / 'tls-secrets.keylog'
            keylog.write_text('synthetic secret')
            cid = 'ab'*8
            directory = capture_directory(artifacts, cid)
            self.assertEqual(directory, artifacts/'pcap'/('campaign-'+cid))
            for index in range(1, 12):
                identity = campaign_attempt_id(cid, index, 1)
                (directory/(identity+'.pcap')).write_bytes(b'capture')
                linked = link_attempt_keylog(artifacts, identity, keylog, campaign_id=cid)
                self.assertEqual(linked.parent, directory)
                self.assertEqual(linked.resolve(), keylog.resolve())
            self.assertEqual(len(list(directory.glob('*.pcap'))), 11)
            self.assertEqual(len(list(directory.glob('*-warmup-*.pcap'))), 1)
            self.assertEqual(len(list(directory.glob('*-measured-*.pcap'))), 10)
            self.assertFalse(list((artifacts/'pcap').glob('*.pcap')))

    def test_phase_numbering_restarts_for_measured_attempts(self):
        cid = 'cd'*8
        self.assertTrue(campaign_attempt_id(cid, 1, 1).endswith('-warmup-0001'))
        self.assertTrue(campaign_attempt_id(cid, 2, 1).endswith('-measured-0001'))
        self.assertTrue(campaign_attempt_id(cid, 11, 1).endswith('-measured-0010'))
        self.assertTrue(campaign_attempt_id(cid, 1, 0).endswith('-measured-0001'))
        self.assertTrue(campaign_attempt_id(cid, 3, 3).endswith('-warmup-0003'))
        self.assertTrue(campaign_attempt_id(cid, 4, 3).endswith('-measured-0001'))

    def test_campaign_paths_reject_traversal_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            for cid in ('../outside', '', 'ab/../../escape'):
                with self.assertRaises(ValueError):
                    capture_directory(artifacts, cid)
            cid = 'ef'*8
            capture_directory(artifacts)
            (artifacts/'pcap'/('campaign-'+cid)).symlink_to(artifacts, target_is_directory=True)
            with self.assertRaises(ValueError):
                capture_directory(artifacts, cid)

    def test_keylog_uses_attempt_name_and_rejects_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            original = artifacts / 'results/run/attempt-0001/tls-secrets.keylog'
            original.parent.mkdir(parents=True)
            original.write_text('secret')
            linked = link_attempt_keylog(artifacts, 'run-a0001', original)
            self.assertEqual(linked.name, 'run-a0001.keylog')
            self.assertEqual(linked.resolve(), original.resolve())
            self.assertEqual(link_attempt_keylog(artifacts, 'run-a0001', original), linked)
            another = artifacts / 'another.keylog'
            another.write_text('different')
            with self.assertRaises(FileExistsError):
                link_attempt_keylog(artifacts, 'run-a0001', another)
            self.assertEqual(artifacts.joinpath('pcap').stat().st_mode & 0o777, 0o700)

    def test_indexes_both_runners_without_moving_or_copying(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp)
            old = artifacts / 'menu/session-x/x509-a.pcap'
            mtc = artifacts / 'mtc-network/session-m/mtc-a.pcap'
            for source in (old, mtc):
                source.parent.mkdir(parents=True)
                source.write_bytes(b'capture')
            directory, count = index_legacy_pcaps(artifacts)
            self.assertEqual(count, 2)
            self.assertTrue(old.is_file())
            self.assertTrue(mtc.is_file())
            self.assertTrue((directory / old.name).is_symlink())
            self.assertTrue((directory / mtc.name).is_symlink())
            self.assertEqual((directory / old.name).read_bytes(), b'capture')
            self.assertEqual(index_legacy_pcaps(artifacts), (directory, 0))


if __name__ == '__main__':
    unittest.main()
