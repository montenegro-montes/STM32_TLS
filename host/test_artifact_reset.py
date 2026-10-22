"""Reset tests use only temporary directories."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import patch

from artifact_reset import artifact_entries, clear_artifacts
from scenario_menu import confirm_artifact_reset, main


class ArtifactResetTests(unittest.TestCase):
    def test_confirmed_reset_removes_outputs_but_keeps_lock_and_external_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            artifacts = base / 'artifacts'
            artifacts.mkdir()
            (artifacts / 'scenario-menu.lock').touch()
            (artifacts / 'run-env.json').write_text('{}')
            (artifacts / 'pcap').mkdir()
            (artifacts / 'pcap' / 'capture.pcap').write_bytes(b'capture')
            external = base / 'outside'
            external.mkdir()
            (external / 'keep.txt').write_text('keep')
            (artifacts / 'external-link').symlink_to(external, target_is_directory=True)

            with patch('scenario_menu.ask', return_value='DELETE ARTIFACTS'):
                with redirect_stdout(StringIO()):
                    confirmed = confirm_artifact_reset(artifacts)
            self.assertIn('pcap', confirmed)
            clear_artifacts(artifacts, confirmed)
            self.assertEqual(artifact_entries(artifacts), ())
            self.assertTrue((artifacts / 'scenario-menu.lock').is_file())
            self.assertEqual((external / 'keep.txt').read_text(), 'keep')

    def test_cancel_or_changed_contents_does_not_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = Path(tmp) / 'artifacts'
            artifacts.mkdir()
            target = artifacts / 'result.json'
            target.write_text('result')
            with patch('scenario_menu.ask', return_value='no'):
                with redirect_stdout(StringIO()):
                    self.assertIsNone(confirm_artifact_reset(artifacts))
            self.assertTrue(target.is_file())
            expected = artifact_entries(artifacts)
            (artifacts / 'new-file').touch()
            with self.assertRaisesRegex(ValueError, 'changed since confirmation'):
                clear_artifacts(artifacts, expected)
            self.assertTrue(target.is_file())

    def test_rejects_symlinked_artifact_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real = base / 'real'
            real.mkdir()
            link = base / 'artifacts'
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'not a symlink'):
                artifact_entries(link)

    def test_menu_reset_stops_bridge_then_clears_and_exits(self):
        class Bridge:
            instance = None
            def __init__(self, session, args):
                self.session = session
                self.port = None
                self.last_status = 'Not started'
                self.stopped = False
                Bridge.instance = self
            def start(self, port):
                self.port = port
                self.last_status = 'READY'
                return True
            def stop(self):
                self.stopped = True

        serial = ModuleType('serial')
        serial_tools = ModuleType('serial.tools')
        serial_tools.list_ports = ModuleType('serial.tools.list_ports')
        serial.tools = serial_tools
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = root / 'artifacts'
            artifacts.mkdir()
            (artifacts / 'old-result.json').write_text('{}')
            real_clear = clear_artifacts

            def checked_clear(path, entries):
                self.assertTrue(Bridge.instance.stopped)
                return real_clear(path, entries)

            with patch.dict(sys.modules, {'serial': serial, 'serial.tools': serial_tools}), \
                 patch.object(sys, 'argv', ['stm32-lab']), \
                 patch('scenario_menu.ROOT', root), \
                 patch('scenario_menu.require_local_image', return_value='sha256:' + 'a' * 64), \
                 patch('scenario_menu.Bridge', Bridge), \
                 patch('scenario_menu.ensure_suite', return_value=(root / 'fixtures', False)), \
                 patch('scenario_menu.wait_for_board', return_value='/dev/test-board'), \
                 patch('scenario_menu.signal.signal'), \
                 patch('scenario_menu.ask', side_effect=('x', 'DELETE ARTIFACTS')), \
                 patch('scenario_menu.clear_artifacts', side_effect=checked_clear):
                with redirect_stdout(StringIO()):
                    self.assertEqual(main(), 0)
            self.assertEqual(artifact_entries(artifacts), ())
            self.assertTrue((artifacts / 'scenario-menu.lock').is_file())


if __name__ == '__main__':
    unittest.main()
