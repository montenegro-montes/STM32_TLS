"""Local menu/launcher checks; no serial, Docker or firmware execution."""
from contextlib import redirect_stdout
import fcntl
from io import StringIO
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scenario_menu import (SCENARIOS, mtc_launcher_command,
                           mtc_network_instructions, run_mtc_launcher)


class MTCMenuTests(unittest.TestCase):
    def test_four_choices_use_one_launcher_with_correct_profile_and_group(self):
        args = SimpleNamespace(board_wait=60, baud=115200, attempt_timeout=300,
                               image=None, results=None, port=None, verbose=False)
        for scenario in SCENARIOS[6:]:
            if scenario[1] in ('mtc-landmark-unavailable', 'mtc-reconnect', 'mtc-coverage-reconnect',
                               'mtc-landmark-expired', 'mtc-landmark-corrupted'):
                continue
            with self.subTest(scenario=scenario[0]):
                self.assertNotIn('[mode', scenario[0])
                command = mtc_launcher_command(scenario, args, Path('/tmp/key.pem'),
                                               Path('/tmp/firmware.elf'))
                self.assertEqual(command[command.index('--group') + 1], scenario[2])
                self.assertEqual(command[command.index('--profile') + 1],
                                 'landmark' if scenario[1] == 'mtc-landmark'
                                 else 'standalone')
                self.assertIn('--mode12-verified' if scenario[1] == 'mtc-landmark'
                              else '--mode8-verified', command)

    def test_pair_cases_do_not_enter_single_credential_launcher(self):
        from scenario_menu import launch_mtc_network
        args = SimpleNamespace(board_wait=60, baud=115200, attempt_timeout=300,
                               image=None, results=None, port=None, verbose=False)
        for choice in (14, 15, 16, 17, 18):
            scenario = SCENARIOS[choice-1]
            with self.subTest(choice=choice):
                with self.assertRaisesRegex(ValueError, 'stm32-measure'):
                    mtc_launcher_command(scenario, args, Path('/tmp/key.pem'),
                                         Path('/tmp/firmware.elf'))
                with self.assertRaisesRegex(ValueError, str(choice)):
                    launch_mtc_network(scenario, args, None, None, None)

    def test_launcher_releases_lock_and_restores_menu_bridge(self):
        class Bridge:
            stopped = False
            restored = False
            port = '/dev/test-board'
            def stop(self):
                self.stopped = True
            def start(self, port):
                self.restored = True
                return True

        with tempfile.TemporaryDirectory() as tmp:
            bridge = Bridge()
            lock_path = Path(tmp) / 'menu.lock'
            with lock_path.open('a') as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

                def child(command, cwd):
                    self.assertTrue(bridge.stopped)
                    with lock_path.open('a') as contender:
                        fcntl.flock(contender.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        fcntl.flock(contender.fileno(), fcntl.LOCK_UN)
                    return SimpleNamespace(returncode=0)

                with patch('scenario_menu.subprocess.run', side_effect=child) as spawn:
                    ports = SimpleNamespace(comports=lambda: [SimpleNamespace(device=bridge.port)])
                    self.assertEqual(run_mtc_launcher(['launcher'], bridge, lock, ports), 0)
                spawn.assert_called_once()
                self.assertTrue(bridge.restored)
                with lock_path.open('a') as contender:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(contender.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_launcher_failure_still_restores_menu_bridge(self):
        class Bridge:
            stopped = False
            restored = False
            port = '/dev/test-board'
            def stop(self):
                self.stopped = True
            def start(self, port):
                self.restored = True
                return True

        with tempfile.TemporaryDirectory() as tmp:
            bridge = Bridge()
            with (Path(tmp) / 'menu.lock').open('a') as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch('scenario_menu.subprocess.run', side_effect=OSError('missing')):
                    with redirect_stdout(StringIO()):
                        ports = SimpleNamespace(comports=lambda: [SimpleNamespace(device=bridge.port)])
                        self.assertEqual(run_mtc_launcher(['launcher'], bridge, lock, ports), 1)
                self.assertTrue(bridge.restored)

    def test_missing_board_returns_to_menu_without_waiting(self):
        class Bridge:
            port = '/dev/test-board'
            def stop(self):
                pass
            def start(self, port):
                raise AssertionError('Bridge must not start when the port is absent')

        with tempfile.TemporaryDirectory() as tmp:
            with (Path(tmp) / 'menu.lock').open('a') as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch('scenario_menu.subprocess.run', return_value=SimpleNamespace(returncode=0)):
                    with redirect_stdout(StringIO()):
                        ports = SimpleNamespace(comports=lambda: [])
                        self.assertEqual(run_mtc_launcher(['launcher'], Bridge(), lock, ports), 0)

    def test_network_help_uses_uart_flow(self):
        for profile, group in (('standalone', 'P-256'),
                               ('landmark', 'SecP256r1MLKEM768')):
            with self.subTest(profile=profile):
                output = StringIO()
                with redirect_stdout(output):
                    mtc_network_instructions(profile, group)
                self.assertIn('UART verdict and trace', output.getvalue())
                self.assertNotIn('close this menu', output.getvalue())


if __name__ == '__main__':
    unittest.main()
