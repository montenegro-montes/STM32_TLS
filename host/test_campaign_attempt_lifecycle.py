"""Exercise the real attempt runner across slots, without serial/Docker/PCAP tools."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from evidence import Evidence, snapshot_attempt
from scenario_menu import execute_attempt


class CampaignAttemptLifecycleTests(unittest.TestCase):
    def test_real_attempt_cleanup_keeps_campaign_bridge_open_for_next_slot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = Evidence(root / 'live')
            campaign = dict(campaign_id='11'*8, marker=False)
            args = SimpleNamespace(attempt_timeout=2, verbose=False, runtime_choice=1,
                                   campaign=campaign, campaign_index=0)
            state = dict(process_alive=True, serial_ready=True, boot_id='boot', boot_monotonic=2,
                         runtime_ready_id='22'*8, runtime_capabilities=0x4001,
                         campaign_ack=dict(campaign_id='11'*8))
            bridge = Mock(evidence_dir=live.directory, state_lock=threading.Lock(), events=[])
            bridge.snapshot.side_effect = lambda: dict(state)
            bridge.attempt_events.side_effect = lambda identity: [dict(event='client_report'),
                                                                  dict(event='campaign_result')]
            for index in range(2):
                identity = f'a{index}'
                args.campaign_index = index
                state['campaign_next'] = dict(campaign_id='11'*8, index=index,
                                             phase='warmup' if index == 0 else 'measured')
                state['runtime_selected'] = dict(attempt_id=identity, ready_id='22'*8,
                                                 choice=1, monotonic=1)
                live.record('tcp_connected', attempt_id=identity,
                            local=['127.0.0.1', 60000+index], remote=['127.0.0.1', 4443])
                live.data('tcp_tx', bytes([65+index]), {'monotonic_ns':1},
                          {'monotonic_ns':2}, attempt_id=identity)
                permitted = threading.Event()
                upstream_ready = threading.Event()
                def proxy_ready():
                    upstream_ready.set()
                    return dict(upstream_tcp_ready=True)
                def allow(*unused):
                    self.assertTrue(upstream_ready.is_set())
                    permitted.set()
                    if index == 1:
                        state['boot_id'] = None  # DONE followed by READY is normal.
                bridge.allow_one_session.side_effect = allow
                process = Mock(stdout=StringIO('ACCEPT\n'))
                process.poll.side_effect = lambda: 0 if permitted.is_set() else None
                capture = Mock(path=root / f'{identity}.pcap', process=None,
                               status=dict(ready=False))
                capture.stop.return_value = dict(complete=True, path=str(capture.path))
                with patch('scenario_menu.index_legacy_pcaps', return_value=(root, 0)), \
                        patch('scenario_menu.capture_directory', return_value=root), \
                        patch('scenario_menu.PacketCapture', return_value=capture), \
                        patch('scenario_menu.subprocess.Popen', return_value=process), \
                        patch('scenario_menu.subprocess.run'), patch('scenario_menu.stop_child'), \
                        patch('scenario_menu.audit_pcap', return_value=dict(status='matched')), \
                        patch('scenario_menu.associate_client_report'), redirect_stdout(StringIO()):
                    record, cancelled = execute_attempt(['fake'], 'owned', identity,
                                                         index+1, args, root, bridge, root,
                                                         proxy_ready=proxy_ready)
                self.assertEqual(record['outcome'], 'server_completed')
                self.assertTrue(record['proxy_readiness']['upstream_tcp_ready'])
                self.assertFalse(cancelled)
                self.assertTrue(record['bridge_evidence_finalized'])
                self.assertTrue(record['bridge_kept_open_for_campaign'])
                self.assertEqual((Path(record['bridge_evidence'])/'tcp_tx.bin').read_bytes(), bytes([65+index]))
                bridge.stop.assert_not_called()
                self.assertFalse(live.closed)
            live.close()

    def test_snapshot_freezes_attempt_bytes_with_rebased_offsets_while_source_stays_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = Evidence(root / 'live')
            for identity, data in [('warmup', b'AA'), ('measured', b'BCD')]:
                live.data('tcp_tx', data, {'monotonic_ns':1}, {'monotonic_ns':2}, attempt_id=identity)
            frozen = snapshot_attempt(live.directory, root / 'frozen', 'measured')
            live.data('tcp_tx', b'next', {'monotonic_ns':3}, {'monotonic_ns':4}, attempt_id='later')
            self.assertEqual((frozen/'tcp_tx.bin').read_bytes(), b'BCD')
            records = [json.loads(line) for line in (frozen/'events.jsonl').read_text().splitlines()]
            chunks = [r for r in records if r['event']=='bytes']
            self.assertEqual([(r['offset'],r['length']) for r in chunks], [(0,3)])
            self.assertTrue((frozen/'manifest.json').is_file())
            self.assertFalse((live.directory/'manifest.json').exists())
            live.close()
