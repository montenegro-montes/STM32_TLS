"""Offline checks for the experimental matrix and segment evidence."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mtu_rtt_campaign import plan
from mtu_rtt_segments import analyze, segment_rows, handshake_duration_ns


def row(frame, source, kind='', random='', seq=0, length=0, ip=60, epoch=None, ack=0):
    return {'tcp.stream':'1', 'frame.number':str(frame),
            'frame.time_epoch':f'{epoch if epoch is not None else frame:.6f}',
            'tcp.srcport':str(source), 'tls.handshake.type':kind,
            'tls.handshake.random':random, 'tcp.seq':str(seq),
            'tcp.ack':str(ack), 'tcp.len':str(length), 'ip.len':str(ip)}


class MtuRttCampaignTest(unittest.TestCase):
    def test_analyze_unpacks_randoms_and_labels_from_keylog(self):
        random='ab'*32
        packets=[row(1,50000,'1',random,epoch=1.0),
                 row(2,4443,seq=1,length=100,ip=140,epoch=1.1),
                 row(3,50000,'20',epoch=1.2,ack=101)]
        with patch('mtu_rtt_segments.extract',return_value=packets), patch(
                'mtu_rtt_segments.keylog_randoms',
                return_value=({random},{'CLIENT_HANDSHAKE_TRAFFIC_SECRET'})):
            segments, duration = analyze('saved.pcap','saved.keylog',attempt_id='a',
                                         phase='measured',mtu=1280,rtt_ms=100)
        self.assertEqual(len(segments),1)
        self.assertEqual(duration,200_000_000)

    def test_minimum_matrix_has_exactly_eighteen_105_attempt_slots(self):
        slots = plan()
        self.assertEqual(len(slots), 18)
        self.assertEqual({item[0] for item in slots}, {'ML-DSA-65'})
        self.assertEqual({(item[1],item[3],item[4]) for item in slots},
                         {(choice,mtu,rtt) for choice in (11,12,13)
                          for mtu in (1280,1500) for rtt in (0,50,100)})
        self.assertEqual(len(plan(extra=True)), 30)

    def test_segment_timing_and_repeat_overlap_do_not_double_count(self):
        random = 'ab'*32
        packets = [row(1,50000,'1',random,epoch=1),
                   row(2,4443,seq=1,length=100,ip=140,epoch=1.1),
                   row(3,4443,seq=101,length=100,ip=140,epoch=1.2),
                   row(4,4443,seq=1,length=100,ip=140,epoch=1.3),
                   row(5,4443,seq=1,length=100,ip=140,epoch=1.4),
                   row(6,50000,'20',epoch=1.5)]
        segments = segment_rows(packets,{random},attempt_id='a',phase='measured',mtu=1280,rtt_ms=50)
        self.assertEqual([item['overlap_bytes'] for item in segments],[0,0,100,100])
        self.assertEqual([item['relative_to_first_server_ns'] for item in segments],
                         [0,100_000_000,200_000_000,300_000_000])
        self.assertEqual(handshake_duration_ns(packets,{random}),500_000_000)

    def test_offload_sized_packet_invalidates_segment_evidence(self):
        random='ab'*32
        packets=[row(1,50000,'1',random),row(2,4443,seq=1,length=1400,ip=1440),
                 row(3,50000,'20')]
        with self.assertRaisesRegex(ValueError,'exceeds applied MTU'):
            segment_rows(packets,{random},attempt_id='a',phase='measured',mtu=1280,rtt_ms=0)

    def test_cumulative_ack_uses_last_newly_covered_segment(self):
        random='ab'*32
        colon_random=':'.join(random[i:i+2] for i in range(0,64,2))
        packets=[row(1,50000,'1',colon_random,epoch=1.0),
                 row(2,4443,seq=1,length=100,ip=140,epoch=1.100),
                 row(3,4443,seq=101,length=412,ip=452,epoch=1.101),
                 row(4,50000,epoch=1.155,ack=513),
                 row(5,50000,'20',epoch=1.5,ack=513)]
        segments=segment_rows(packets,{random},attempt_id='a',phase='measured',
                              mtu=1280,rtt_ms=100)
        self.assertEqual([item['tcp_payload_bytes'] for item in segments],[100,412])
        self.assertIsNone(segments[0]['ack_rtt_sample_ns'])
        self.assertEqual(segments[1]['ack_rtt_sample_ns'],54_000_000)


if __name__ == '__main__':
    unittest.main()
