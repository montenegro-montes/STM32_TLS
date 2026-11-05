"""Offline profile, protocol and retained GPIO-clock regression tests."""
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

import campaign_protocol as cp
from signature_profiles import PROFILES, profile
from signature_fixtures import analysis_fixture, selected_fixture
from phase_energy import phase_windows, integrate_phase_windows
import test_phase_energy as baseline_energy
from campaign_phase_energy import analyze_campaign_phases
from build_signature_fixtures import credential_ids


class SignatureCampaignTests(unittest.TestCase):
    def test_generated_p256_is_selected_without_falling_back_to_historical_material(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);folder=root/'profile-00';folder.mkdir()
            public=b'synthetic public header';(root/'signature_fixture_profiles.h').write_bytes(public)
            (root/'manifest.json').write_text(json.dumps(dict(profiles=['profile-00'],
                public_header_sha256=hashlib.sha256(public).hexdigest())))
            material=b'synthetic new P-256 root';(folder/'root.der').write_bytes(material)
            (folder/'manifest.json').write_text(json.dumps(dict(signature_id=0,
                signature_profile='P-256/SHA-256',valid_from=0,valid_until=4102444800,
                files={'root.der':hashlib.sha256(material).hexdigest()})))
            args=SimpleNamespace(signature='P-256/SHA-256',signature_fixtures=root,legacy_reset=False)
            self.assertEqual(selected_fixture(args)[0],folder.resolve())
            (folder/'root.der').write_bytes(b'changed root')
            with self.assertRaises(ValueError):selected_fixture(args)
            args.legacy_reset=True
            self.assertIsNone(selected_fixture(args))

    def test_all_profiles_and_versioned_request(self):
        self.assertEqual(credential_ids('32473.203')['mtc-landmark'],'32473.203.1.1.1')
        self.assertEqual(len(PROFILES),12)
        self.assertEqual(len({p.sigalg for p in PROFILES}),12)
        self.assertEqual(len({p.tls_codepoint for p in PROFILES}),12)
        self.assertEqual(sum(p.name.startswith('SLH-DSA-') for p in PROFILES),6)
        args=('00'*8,'11'*8,1,0,2,300000,True)
        baseline=cp.request(*args)
        self.assertEqual(len(baseline),27)
        self.assertEqual(baseline[8],1)
        for item in PROFILES:
            self.assertEqual(profile(item.id),item)
            wire=cp.request(*args,signature=item.id)
            self.assertEqual(len(wire),28)
            self.assertEqual(wire[8],2)
            self.assertEqual(wire[-1],item.id)
        for invalid in (-1,7,9,11,13,15,17,18,True,'3'):
            with self.assertRaises(ValueError):cp.request(*args,signature=invalid)

    def test_analysis_requires_saved_manifest_and_file_pins(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);fixtures=folder/'mtc-standalone';fixtures.mkdir()
            (folder/'root.der').write_bytes(b'public test root')
            manifest=dict(signature_id=3,signature_profile='ML-DSA-44',files={
                'root.der':hashlib.sha256((folder/'root.der').read_bytes()).hexdigest()})
            raw=json.dumps(manifest).encode();(folder/'manifest.json').write_bytes(raw)
            record=dict(signature_preparation=dict(signature='ML-DSA-44',
                signature_manifest_sha256=hashlib.sha256(raw).hexdigest()))
            self.assertEqual(analysis_fixture(record,fixtures,'mtc-standalone'),manifest)
            with self.assertRaises(ValueError):analysis_fixture({},fixtures,'mtc-standalone')
            (folder/'root.der').write_bytes(b'changed')
            with self.assertRaises(ValueError):analysis_fixture(record,fixtures,'mtc-standalone')


class CampaignClockTests(unittest.TestCase):
    def records(self,offset_ms=60000):
        record,metadata=baseline_energy.PhaseEnergyTests().records()
        anchor=dict(profile='campaign-gpio-cycle-origin-v1',ready_id='nonce',probe_attempt_id='attempt',
                    target_tick_ms=100,target_cycle32=12345,core_clock_hz=80000000)
        metadata.update(campaign_anchor=anchor,campaign_id='11'*8)
        record['campaign_id']='11'*8
        record['client_verdict']['core_clock_hz']=80000000
        for p in record['client_verdict']['points']:
            elapsed=offset_ms+p['target_tick_ms']
            p.update(target_tick_ms=100+elapsed,target_cycle32=(12345+elapsed*80000)&0xffffffff)
        return record,metadata

    def test_campaign_cycle_wrap_uses_tick_clock(self):
        for offset in (0,60000,600000):
            record,metadata=self.records(offset)
            windows,_=phase_windows(record,metadata,offset/1000+0.005)
            self.assertEqual(windows['tls_handshake'],(Decimal(offset)/1000+Decimal('.001'),
                                                      Decimal(offset)/1000+Decimal('.003')))

    def test_mismatched_boot_clock_or_campaign_fails_closed(self):
        for field,value in (('ready_id','other'),('core_clock_hz',40000000),('probe_attempt_id','other')):
            record,metadata=self.records()
            metadata['campaign_anchor'][field]=value
            with self.assertRaises(ValueError):phase_windows(record,metadata,61)
        record,metadata=self.records();record['campaign_id']='22'*8
        with self.assertRaises(ValueError):phase_windows(record,metadata,61)

    def test_nested_and_disjoint_windows_one_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=baseline_energy.PhaseEnergyTests().sample_file(Path(tmp))
            result=integrate_phase_windows(path,{'first':(Decimal(0),Decimal('.002')),
                'nested':(Decimal('.001'),Decimal('.002')),
                'later':(Decimal('.004'),Decimal('.005'))},1000,2)
            self.assertEqual(result['first']['energy_j'],.004)
            self.assertEqual(result['nested']['energy_j'],.002)
            self.assertEqual(result['later']['energy_j'],.002)

    def test_energy_statistics_exclude_warmups_and_keep_phase_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);(folder/'power').mkdir()
            baseline_energy.PhaseEnergyTests().sample_file(folder/'power')
            record,metadata=self.records(0)
            rows=[]
            for index,phase in enumerate(('warmup','measured')):
                identity='attempt-'+str(index)
                saved=dict(record,attempt_id=identity)
                (folder/(identity+'-host.json')).write_text(json.dumps(saved))
                rows.append(dict(attempt_id=identity,campaign_id='11'*8,index=index,phase=phase,
                                 scenario_passed=True,handshake_success=True))
            power=dict(status='complete',capture=metadata,storage_directory='power',
                       metrics=dict(integrated_duration_s=.005))
            result=analyze_campaign_phases(rows,folder,power)
            self.assertEqual(result['status'],'ESTIMATED')
            self.assertEqual(result['measured_success_samples'],1)
            self.assertEqual(result['measured_handshake_energy_mean_estimated_j'],.004)
            self.assertTrue((folder/'phase-energy.csv').is_file())
