"""Offline analysis contracts; no serial port, Docker or new TLS sessions."""
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_client_metrics as metric_fixtures
import test_phase_energy as power_fixtures
from analysis_operations import (read_details, operation_report, phase_reports,
                                 flatten_operations, saved_adjustment, print_operations)
from acquisition_analysis import file_identity


class OperationAnalysisTests(unittest.TestCase):
    def test_persistent_container_legacy_fixture_recovery_preserves_depth(self):
        from signature_fixtures import recorded_fixture_folder
        record=dict(signature_preparation=dict(signature_bundle='/private/bundle/profile-00'))
        self.assertEqual(recorded_fixture_folder(record,'x509'),Path('/private/bundle/profile-00/x509'))
        self.assertEqual(recorded_fixture_folder(record,'mtc-standalone'),Path('/private/bundle/profile-00/mtc-standalone'))
        record['signature_preparation']['x509_depth']=3
        with self.assertRaises(ValueError):recorded_fixture_folder(record,'x509')
        record['signature_preparation']['x509_fixture_folder']='/private/depth3'
        self.assertEqual(recorded_fixture_folder(record,'x509'),Path('/private/depth3'))
        record['signature_preparation'].pop('x509_fixture_folder')
        record['signature_preparation'].pop('x509_depth')
        record['command']=['--x509-depth','3']
        with self.assertRaises(ValueError):recorded_fixture_folder(record,'x509')

    def record(self,rows):
        verdict=metric_fixtures.report()
        return dict(attempt_id='attempt',confirmed_boot_id=verdict['boot_id'],client_verdict=verdict,
                    bridge_events=[dict(event='client_metrics',attempt_id='attempt',
                                        fragment=metric_fixtures.fragment(rows))])

    def test_source_fragments_override_stale_derived_totals(self):
        record=self.record([metric_fixtures.row()])
        record['client_metrics']=dict(status='AVAILABLE',tls_bytes_sent=999999)
        details=read_details(record)
        self.assertEqual(details['status'],'AVAILABLE')
        self.assertEqual(details['tls_bytes_sent'],500)

    def test_retry_details_use_second_confirmed_boot(self):
        record = self.record([metric_fixtures.row()])
        record['confirmed_boot_id'] = 'ff' * 8
        record['retry_boot_id'] = record['client_verdict']['boot_id']
        self.assertEqual(read_details(record)['status'], 'AVAILABLE')
        record['retry_boot_id'] = 'ee' * 8
        self.assertEqual(read_details(record)['status'], 'UNAVAILABLE')

    def test_other_attempt_boot_and_bad_parent_fail_closed(self):
        for problem in ('attempt','boot','parent'):
            with self.subTest(problem=problem):
                record=self.record([metric_fixtures.row(end_tick=1,end_cycle=80000),
                                    metric_fixtures.row(parent=0,tick=2,cycle=160000,end_tick=3,end_cycle=240000)])
                if problem=='attempt':record['bridge_events'][0]['attempt_id']='other'
                if problem=='boot':record['confirmed_boot_id']='ff'*8
                self.assertEqual(read_details(record)['status'],'UNAVAILABLE')

    def test_old_captures_and_missing_new_fragments_remain_distinct(self):
        self.assertEqual(read_details(dict(client_verdict={}))['status'],'NOT_INSTRUMENTED')
        self.assertEqual(read_details(dict(client_metrics=dict(spans=[{}])))['status'],'UNAVAILABLE')

    def test_disjoint_operation_sums_and_energy_units(self):
        details=read_details(self.record([
            metric_fixtures.row(result=500),
            metric_fixtures.row(result=500,tick=1,cycle=80000,end_tick=2,end_cycle=160000)]))
        energy=dict(phases={
            'tls_send_callback@0000':dict(status='ESTIMATED',energy_j=0.001),
            'tls_send_callback@0001':dict(status='ESTIMATED',energy_j=0.002)},
            adjusted_phases={
            'tls_send_callback@0000':dict(status='ESTIMATED',energy_j=0.0009),
            'tls_send_callback@0001':dict(status='ESTIMATED',energy_j=0.0018)})
        output=operation_report(details,energy)
        group=output['groups'][0]
        self.assertEqual(group['duration_ns'],2000000)
        self.assertEqual(group['calls'],2)
        self.assertAlmostEqual(group['energy_j'],0.003)
        self.assertAlmostEqual(group['energy_adjusted_estimated_j'],0.0027)
        flat=flatten_operations(output)
        self.assertEqual(flat['stm32_tls_connection_bytes_sent'],1000)
        self.assertEqual(flat['stm32_op_tls_send_callback_duration_ns'],2000000)
        with redirect_stdout(io.StringIO()) as stream:print_operations(output)
        self.assertIn('adjusted mJ',stream.getvalue())
        self.assertNotIn('WHOLE CAMPAIGN',stream.getvalue())

    def test_nested_calls_are_not_summed_into_time_or_energy(self):
        details=read_details(self.record([
            metric_fixtures.row(kind=12,result=0,end_tick=2,end_cycle=160000),
            metric_fixtures.row(kind=12,result=0,parent=0)]))
        output=operation_report(details,dict(phases={
            'hkdf@0000':dict(energy_j=0.003),'hkdf@0001':dict(energy_j=0.001)}))
        self.assertIsNone(output['groups'][0]['duration_ns'])
        self.assertIsNone(output['groups'][0]['energy_j'])

    def test_reintegration_uses_same_capture_and_retains_short_phase_null(self):
        fixture=power_fixtures.PhaseEnergyTests()
        record,metadata=fixture.records()
        record['client_metrics']=dict(status='AVAILABLE',spans=[
            dict(id=0,operation='ecdhe_keygen',duration_ns=2000000,
                 start=dict(target_tick_ms=1,target_cycle32=1000),
                 end=dict(target_tick_ms=3,target_cycle32=3000)),
            dict(id=1,operation='hkdf',duration_ns=50000,
                 start=dict(target_tick_ms=1,target_cycle32=1000),
                 end=dict(target_tick_ms=1,target_cycle32=1050))])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);path=fixture.sample_file(root)
            power=dict(status='AVAILABLE',capture_metadata=metadata,power_directory=str(root),
                       files={'current.csv':file_identity(path)},integrated_duration_s=0.005)
            correction=dict(offset_s=0,scale=1.001,source_sha256='ab'*32)
            with patch('analysis_operations.saved_adjustment',return_value=correction):
                output=phase_reports({'attempt':record},power,{},root)['attempt']
            self.assertAlmostEqual(output['phases']['ecdhe_keygen@0000']['energy_j'],0.004)
            self.assertAlmostEqual(output['adjusted_phases']['ecdhe_keygen@0000']['energy_j'],0.004004)
            self.assertIsNone(output['phases']['hkdf@0001']['energy_j'])
            path.write_text('tampered samples')
            output=phase_reports({'attempt':record},power)['attempt']
            self.assertEqual(output['status'],'UNAVAILABLE')
            self.assertEqual(output['phases'],{})

    def test_archive_hash_coefficients_and_capture_identity_are_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);sample_hash='ab'*32
            capture=dict(sample_rate_hz=20000,voltage_reference_v=3.3,identity='meter',
                         firmware='v1',trigger_mode='hardware',campaign_anchor=dict(core_clock_hz=80000000))
            fit=dict(status='PROVISIONAL',mapping='sample_time_s = offset_s + scale * mcu_elapsed_s',
                     offset_s=0,scale=1.00056,max_residual_s=0.0002,matched_edges=11)
            data=dict(schema=1,kind='cpu-load-sync-calibration',status='PROVISIONAL',fit=fit,
                      sample_rate_hz=20000,sample_sha256=sample_hash,
                      clock_reference=dict(lse_msi_enabled=True),pattern=dict(core_clock_hz=80000000),
                      capture=dict(capture,files={'current.csv':dict(sha256=sample_hash)}))
            raw=json.dumps(data).encode();archive=root/'sync-calibration.json';archive.write_bytes(raw)
            selected=dict(offset_s=0,scale=1.00056,max_residual_s=0.0002,
                          capture_match_confirmed=True,source_sha256=hashlib.sha256(raw).hexdigest(),
                          sample_rate_hz=20000,voltage_reference_v=3.3,meter_identity='meter',
                          meter_firmware='v1',core_clock_hz=80000000,lse_msi_enabled=True,sample_sha256=sample_hash)
            campaign=dict(sync_adjustment=selected,clock_reference=dict(lse_msi_enabled=True))
            self.assertEqual(saved_adjustment(campaign,root,capture)['scale'],1.00056)
            with self.assertRaises(ValueError):saved_adjustment(campaign,root,dict(capture,identity='other'))
            archive.write_text('{}')
            with self.assertRaisesRegex(ValueError,'SHA-256'):saved_adjustment(campaign,root,capture)
