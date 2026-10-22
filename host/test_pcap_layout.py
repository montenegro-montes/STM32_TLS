"""Historical PCAP indexing must leave original captures intact."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pcap_layout import index_legacy_pcaps, link_attempt_keylog


class PcapLayoutTest(unittest.TestCase):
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
