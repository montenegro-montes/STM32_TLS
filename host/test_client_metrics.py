"""Offline tests for the bounded RAM span extension and result attribution."""
import json
from pathlib import Path
import struct
import tempfile
import unittest

from client_metrics import ENTRY, OPERATIONS, parse_metrics, assemble_metrics
from metric_results import write_metric_results


def row(kind=19, result=500, parent=65535, position=65535, flags=1,
        tick=0, cycle=0, end_tick=1, end_cycle=80000, size=0):
    return ENTRY.pack(parent,kind,flags,1,position,0,result,tick,cycle,end_tick,end_cycle,size)


def fragment(rows, total=None, first=0, flags=2):
    header=bytes(8)+bytes([1])*8+bytes([1,flags])
    return parse_metrics(header+struct.pack('!HHBB',len(rows) if total is None else total,first,len(rows),0)+b''.join(rows))


def report():
    return dict(boot_id='00'*8,session_id='01'*8,core_clock_hz=80000000,
                cycle_counter_enabled=True,points=[])


class ClientMetricTests(unittest.TestCase):
    def test_live_decrypt_and_transcript_bytes_survive_metric_decode(self):
        data = assemble_metrics(report(), [fragment([
            row(kind=14, result=0, size=11118),
            row(kind=30, result=0, size=11113),
        ])])
        self.assertEqual([span['bytes'] for span in data['spans']], [11118, 11113])

    def test_extended_tls_and_uart_kinds_preserve_parent_and_bytes(self):
        self.assertEqual([OPERATIONS[k] for k in range(36,45)], [
            'x25519_keygen', 'x25519_shared_secret', 'client_hello_build_send',
            'process_reply', 'server_hello_processing',
            'encrypted_extensions_processing', 'uart_frame_receive',
            'uart_pending_copy', 'uart_tx_blocking'])
        data=assemble_metrics(report(),[fragment([
            row(kind=39,result=0,end_tick=3,end_cycle=240000),
            row(kind=40,result=0,parent=0,end_tick=1,end_cycle=80000),
            row(kind=43,result=12,parent=0,end_tick=1,end_cycle=80000,size=12)])])
        self.assertEqual(data['spans'][1]['parent_id'],0)
        self.assertEqual(data['spans'][2]['bytes'],12)

    def test_counter_snapshot_reports_bytes_without_fictitious_time_or_energy(self):
        data=assemble_metrics(report(),[fragment([row(kind=34,result=0,size=123)])])
        self.assertEqual(data['physical_uart_receive_bytes'],123)
        self.assertEqual(data['spans'][0]['status'],'AVAILABLE')
        self.assertIsNone(data['spans'][0]['duration_ns'])
        self.assertEqual(data['spans'][0]['measurement_kind'],'counter_snapshot')

    def test_callback_bytes_count_only_positive_returns(self):
        data=assemble_metrics(report(),[fragment([row(result=500),row(result=-2),row(result=500)])])
        self.assertEqual(data['tls_bytes_sent'],1000)
        self.assertEqual(data['invocation_counts']['tls_send_callback'],3)
        self.assertEqual(data['spans'][0]['duration_ns'],1000000)
        self.assertIsNone(data['spans'][0]['energy_j'])

    def test_missing_duplicate_and_mixed_fragments_rejected(self):
        one=fragment([row()],total=2)
        with self.assertRaises(ValueError):assemble_metrics(report(),[one])
        with self.assertRaises(ValueError):assemble_metrics(report(),[one,one])
        wrong=fragment([row()],first=1,total=2);wrong['session_id']='ff'*8
        with self.assertRaises(ValueError):assemble_metrics(report(),[one,wrong])

    def test_parent_position_result_and_invalid_signature_are_preserved(self):
        data=assemble_metrics(report(),[fragment([
            row(kind=7,result=0,position=2,end_tick=2,end_cycle=160000),
            row(kind=2,result=0,parent=0,position=2,flags=3)])])
        child=data['spans'][1]
        self.assertEqual(child['parent_id'],0)
        self.assertEqual(child['certificate_position'],2)
        self.assertEqual(child['api_result'],0)
        self.assertIs(child['verification_valid'],False)
        with self.assertRaises(ValueError):fragment([row(parent=0)])

    def test_overflow_and_disabled_do_not_publish_partial_totals(self):
        data=assemble_metrics(report(),[fragment([row()],flags=3)])
        self.assertEqual(data['status'],'UNAVAILABLE')
        self.assertIsNone(data['tls_bytes_sent'])
        self.assertEqual(data['invocation_counts'],{})
        self.assertIsNone(data['spans'][0]['duration_ns'])
        self.assertEqual(assemble_metrics(report(),[fragment([],flags=0)])['status'],'UNAVAILABLE')

    def test_multiple_dwt_wraps_resolved_against_tick(self):
        span=row(tick=0,cycle=0,end_tick=120000,end_cycle=(120*80000000)&0xffffffff)
        data=assemble_metrics(report(),[fragment([span])])
        self.assertEqual(data['spans'][0]['duration_ns'],120*10**9)
        self.assertEqual(data['spans'][0]['cycles'],120*80000000)

    def test_bad_clock_or_unclosed_span_has_null_duration(self):
        data=assemble_metrics(report(),[fragment([row(end_tick=1000,end_cycle=10)])])
        self.assertIsNone(data['spans'][0]['duration_ns'])
        data=assemble_metrics(report(),[fragment([row(flags=0)])])
        self.assertIsNone(data['spans'][0]['duration_ns'])

    def test_failed_hal_send_does_not_claim_zero_physical_bytes(self):
        data=assemble_metrics(report(),[fragment([row(kind=21,result=-1)])])
        self.assertIsNone(data['spans'][0]['bytes'])
        self.assertIsNone(data['uart_tx_wire_bytes'])

    def test_export_retains_warmups_errors_but_excludes_them_from_statistics(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp);results=[]
            for index,(phase,ok) in enumerate([('warmup',True),('measured',False),('measured',True)]):
                identity='attempt-'+str(index)
                results.append(dict(attempt_id=identity,index=index,phase=phase,
                                    scenario='valid',scenario_passed=ok,handshake_success=ok,result=0 if ok else -1))
                data=assemble_metrics(report(),[fragment([row(kind=3,result=0)])])
                record=dict(client_metrics=data,client_verdict=dict(passed=ok,core_clock_hz=80000000),
                            pcap=dict(complete=True,byte_audit=dict(status='matched')))
                (directory/(identity+'-host.json')).write_text(json.dumps(record))
            write_metric_results(directory,dict(campaign=dict(campaign_id='campaign'),results=results))
            saved=json.loads((directory/'operation-metrics.json').read_text())
            self.assertEqual(len(saved['spans']),3)
            self.assertEqual(saved['statistics']['ecdhe_keygen']['connection_samples'],1)
            self.assertIsNone(saved['spans'][0]['energy_j'])

    def test_nested_same_operation_is_not_summed(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            data=assemble_metrics(report(),[fragment([
                row(kind=12,result=0,end_tick=2,end_cycle=160000),
                row(kind=12,result=0,parent=0,end_tick=1,end_cycle=80000)])])
            (directory/'attempt-host.json').write_text(json.dumps(dict(client_metrics=data,
                client_verdict=dict(passed=True),pcap=dict(complete=True,byte_audit=dict(status='matched')))))
            write_metric_results(directory,dict(campaign=dict(campaign_id='campaign'),results=[
                dict(attempt_id='attempt',index=0,phase='measured',scenario='valid',scenario_passed=True,handshake_success=True)]))
            saved=json.loads((directory/'operation-metrics.json').read_text())
            self.assertEqual(saved['statistics'],{})
