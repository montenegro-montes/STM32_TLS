#!/usr/bin/env python3
"""Consecutive TLS campaigns on mode 14, without debugger or target reset.

Campaigns use the existing UART/TCP bridge and TLS servers. PF13 marks measured
connect loops; current acquisition is automatic after a confirmed TGI probe. --legacy-reset retains the
historical single-selection measurement workflow.
"""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import ssl
import subprocess
import sys
import uuid

from scenario_menu import (ROOT, SCENARIOS, Bridge, ask, field, section,
                           wait_for_board, execute_attempt)
from runtime_control import RuntimeControl, SWEEP_BAUDS
from docker_preflight import require_local_image
from x509_fixture_manager import ensure_suite
from mtc_network_run import check_window
from mtc_key_lookup import checked_public_key, find_matching_source_key
from measurement_capture import preserve_capture
from stlink_v3pwr import STLinkCapture
from stlink_ports import (macos_stlink_ports, identify_ports, v3pwr_candidates,
                          board_uart_candidates, discover_power_roles)
from prepare_run import atomic_text
from pcap_layout import campaign_attempt_id, campaign_label, campaign_name
from signature_profiles import PROFILES, CAMPAIGN_PROFILES, profile as signature_profile
from signature_fixtures import selected_fixture
from signature_setup import (restore_bundle, prepare_credentials, build_instructions,
                             require_firmware_material, local_credentials, install_public_header)
from credential_container import checked_container_key


# Menu positions are independent of the existing firmware protocol IDs.
MEASUREMENT_OPTIONS = (
    ('Classical X.509 / P-256', 1),
    ('Classical X.509 / SecP256r1MLKEM768', 6),
    ('MTC standalone / P-256', 7),
    ('MTC standalone / SecP256r1MLKEM768', 8),
    ('MTC landmark / P-256', 9),
    ('MTC landmark / SecP256r1MLKEM768', 10),
    ('Classical X.509 / X25519MLKEM768', 11),
    ('MTC A4 direct Standalone / X25519MLKEM768', 12),
    ('MTC landmark / X25519MLKEM768', 13),
    ('MTC Landmark mismatch then Standalone reconnection / X25519MLKEM768', 15),
    ('MTC A1.1 expired local Landmark then Standalone / X25519MLKEM768', 17),
    ('MTC A1.2 corrupted local Landmark then Standalone / X25519MLKEM768', 18),
    ('MTC A2 coverage reconnection / X25519MLKEM768', 16),
)


class MeasurementBridge(Bridge):
    def __init__(self, session, args):
        self.runtime_control = RuntimeControl(session / 'runtime-selection.json')
        args.runtime_control = self.runtime_control.path
        super().__init__(session, args)
        args._shutdown_bridge=self

    def pause_sessions(self):
        super().pause_sessions()
        self.runtime_control.revoke()


def clean_artifacts(artifacts, lock, *, everything=False):
    """Clear selected output after confirmation, always retaining the held lock."""
    if artifacts != ROOT / 'artifacts' or artifacts.is_symlink():
        raise ValueError('Cleanup is restricted to the repository artifacts directory')
    lock_path = artifacts / 'scenario-menu.lock'
    if lock_path.is_symlink() or not os.path.samestat(os.fstat(lock.fileno()), lock_path.stat()):
        raise ValueError('Menu lock changed; cleanup refused')
    campaign_directories = {'measurement', 'pcap', 'results', 'analysis', 'menu', 'mtc-network'}
    entries = sorted((entry for entry in artifacts.iterdir()
                      if entry != lock_path and (everything or entry.name in campaign_directories)),
                     key=lambda entry: entry.name)
    section('CLEAR ALL ARTIFACTS - permanent deletion' if everything else
            'CLEAR CAMPAIGN DATA - permanent deletion')
    field('Directory', artifacts)
    if not entries:
        print('  No artifacts to remove.' if everything else '  No campaign data to remove.')
        return False
    for entry in entries:
        print('  ' + entry.name)
    if everything:
        print('  Deletes ALL listed artifacts, including calibration, private fixture keys, credentials and firmware builds.')
        print('  Repository sources, host keys outside artifacts, backups and Docker images are kept.')
        print('  Regenerated credentials require rebuilding and flashing matching firmware.')
        print('  The menu exits after full cleanup. VOUT is unchanged; use p first to turn it off.')
    else:
        print('  Deletes only the listed campaign results, measurements, logs, PCAPs and reports.')
        print('  Calibration, credentials/fixtures, provisioning metadata, firmware builds and Docker images are kept.')
    print('  Close any other tools writing artifacts before continuing.')
    confirmation = 'DELETE ALL ARTIFACTS' if everything else 'CLEAN'
    if ask('  Type '+confirmation+' to delete, or Enter to cancel: ') != confirmation:
        print('  Cleanup cancelled.')
        return False
    for entry in entries:
        # Unlink symlinks themselves; never recurse into their targets.
        if entry.is_symlink() or not entry.is_dir():
            entry.unlink()
        else:
            shutil.rmtree(entry)
    print('  All artifacts cleared; the active menu lock is retained.' if everything else
          '  Campaign data cleared. Calibration, fixtures and the active menu lock are retained.')
    return True


def configure_meter_at_startup(args, list_ports):
    """Resolve the acquisition mode before any TLS scenario or server setup."""
    args.startup_usb_roles = {}
    args.startup_port_probe_diagnostics = {}
    if args.functional_only:
        section('DEVICE SETUP')
        print('  NO METER: keeping TLS evidence and available timing; no instrument access or VOUT control.')
        return True
    if args.meter_backend == 'external':
        section('DEVICE SETUP')
        print('  External power capture selected; no instrument connection is required here.')
        return True
    while True:
        section('DEVICE SETUP - STLINK-V3PWR')
        metadata, note = macos_stlink_ports()
        available = list(list_ports.comports())
        candidates = v3pwr_candidates(available)
        if candidates and not args.meter_port and not any(
                metadata.get(p.device, {}).get('interface') == 4 for p in candidates):
            print('  USB roles unavailable. Close/release CubeMonitor-Power for identity discovery.')
            print('  Sending only whoami to V3PWR candidates; no supply or acquisition commands.')
            metadata, diagnostics = discover_power_roles(available, metadata, args.port)
            args.startup_port_probe_diagnostics = diagnostics
            for device, result in diagnostics.items():
                field(device, result)
        args.startup_usb_roles = metadata
        try:
            board, meter = identify_ports(available, metadata, args.port, args.meter_port)
            if meter and meter in {p.device for p in available}:
                if board and Path(board).resolve() == Path(meter).resolve():
                    raise ValueError('Board UART and meter PWR must be different ports')
                args.port, args.meter_port = board, meter
                field('Board UART', board or 'Will be selected when the board connects')
                field('Meter PWR', meter)
                for candidate in candidates:
                    if metadata.get(candidate.device, {}).get('interface') == 1 and candidate.device != board:
                        field('V3PWR UART (unused)', candidate.device)
                print('  Close/release the meter GUI before starting a TLS run.')
                print('  Campaigns check PF13/TGI before automatic acquisition; manual fallback if unconfirmed.'
                      if not getattr(args, 'legacy_reset', True) else
                      '  Instrument identity and current samples are checked again before TLS.')
                return True
        except ValueError as exc:
            print('  ' + str(exc))
        print('  Meter not found or its PWR port could not be identified unambiguously.')
        if note:
            print('  ' + note)
        print('   1. Retry detection after connecting the meter')
        print('   2. Select the PWR port manually')
        print('   3. Continue without a meter (TLS evidence and timing only)')
        print('   q. Quit')
        choice = ask('  Device setup > ').lower()
        if choice == 'q':
            return False
        if choice == '3':
            args.functional_only = True
            args.meter_port = None
            # Keep a positively identified UART, never the PWR interface.
            try:
                args.port, _ = identify_ports(available, metadata, args.port, None)
            except ValueError:
                args.port = None
            print('  Continuing without power acquisition.')
            return True
        if choice == '1':
            continue
        if choice != '2':
            continue
        if not candidates:
            print('  No USB 0483:3757 V3PWR ports found. Connect the meter or continue without it.')
            continue
        for index, candidate in enumerate(candidates, 1):
            role = metadata.get(candidate.device, {}).get('interface')
            label = {1: ' [V3PWR UART]', 4: ' [METER PWR]'}.get(role, '')
            print(f'  {index:2}. {candidate.device}  {candidate.description}{label}')
        selected = ask('  PWR port number or path [Enter = back]: ')
        if not selected:
            continue
        if selected.isdigit() and 1 <= int(selected) <= len(candidates):
            selected = candidates[int(selected) - 1].device
        if selected not in {p.device for p in candidates}:
            print('  Select a listed STLINK-V3PWR port.')
            continue
        try:
            board, meter = identify_ports(available, metadata, args.port, selected)
            if board and Path(board).resolve() == Path(meter).resolve():
                raise ValueError('Board UART and meter PWR must be different ports')
        except ValueError as exc:
            print('  ' + str(exc))
            continue
        args.port, args.meter_port = board, meter
        field('Board UART', board or 'Will be selected when the board connects')
        field('Selected meter PWR', meter)
        print('  Close/release the meter GUI before starting a TLS run.')
        return True


def confirm_vout_power_on(voltage):
    section('VOUT POWER')
    field('Current state', 'OFF')
    field('Configured reference (V)', voltage)
    print('  Enable OUT/VOUT at this reference voltage to power the connected target.')
    print('  Voltage and AUX settings will not be changed. VOUT will remain ON after the run.')
    return ask('  Enable VOUT now? [y/N] ').lower() in ('y', 'yes')


def power_on_vout(args, artifacts):
    """Reuse verified supply preparation without acquisition or target reset."""
    if args.functional_only or args.meter_backend != 'stlink-v3pwr' or not args.meter_port:
        print('  No active V3PWR selection. Use u to configure the meter first.')
        return False
    operation = 'power-on-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:6]
    parent = artifacts / 'power-control'
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    control = STLinkCapture(parent / operation, args.meter_port, args.meter_rate)
    try:
        print('  Checking VOUT. Close/release CubeMonitor-Power first.')
        info = control.prepare(confirm_power_on=confirm_vout_power_on)
        if info.get('vout_enabled_by_runner'):
            args.meter_thermal_ready=False
            args.meter_reference_c=None
        field('Meter VOUT', info['vout_state_after_prepare'])
        field('VOUT reference (V)', info['voltage_reference_v'])
        print('  Supply remains ON between campaigns; no reset or acquisition was requested.')
        return True
    except (OSError, ValueError, RuntimeError) as exc:
        print('  VOUT preparation failed: ' + str(exc))
        return False
    finally:
        if control.directory.is_dir():
            control.stop()
            field('Saved power-control log', control.directory / 'capture.json')


def power_off_vout(args, artifacts):
    if args.functional_only or args.meter_backend != 'stlink-v3pwr' or not args.meter_port:
        print('  No active V3PWR selection. Use u to configure the meter first.')
        return False
    section('POWER OFF VOUT')
    field('Meter PWR', args.meter_port)
    print('  Close/release the meter GUI. Only OUT/VOUT will be switched off.')
    operation = 'power-off-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:6]
    parent = artifacts / 'power-control'
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    control = STLinkCapture(parent / operation, args.meter_port, args.meter_rate)
    try:
        info = control.power_off_vout()
        args.meter_thermal_ready=False
        args.meter_reference_c=None
        args.meter_last_temperature_c=None
        field('Meter VOUT', info['vout_state_after_power_off'])
        print('  VOUT is confirmed OFF. AUX and voltage settings were not changed.')
        return True
    except (OSError, ValueError, RuntimeError) as exc:
        print('  Power-off not confirmed: ' + str(exc))
        return False
    finally:
        if control.directory.is_dir():
            try:
                control.stop()
                field('Saved power-control log', control.directory / 'capture.json')
            except Exception as exc:
                print('  Power-control log finalization failed: ' + str(exc))


def prepare_meter_thermal(args, artifacts):
    """Optional idle-menu conditioning through the same meter capture API."""
    if args.functional_only or args.meter_backend!='stlink-v3pwr' or not args.meter_port:
        print('  No active meter. Use u to configure devices; no instrument command sent.')
        return False
    operation='thermal-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
    parent=artifacts/'power-control';parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    control=STLinkCapture(parent/operation,args.meter_port,args.meter_rate,
        settle_seconds=0 if getattr(args,'meter_thermal_ready',False) else args.meter_settle_seconds,
        reference_temperature=args.meter_reference_c,cooldown_seconds=args.meter_cooldown_max_seconds)
    try:
        supply=control.prepare(confirm_power_on=confirm_vout_power_on)
        if supply.get('vout_enabled_by_runner'):
            args.meter_thermal_ready=False;args.meter_reference_c=None
            control.reference_temperature=None;control.settle_seconds=args.meter_settle_seconds
        control.condition_for_measurement()
        args.meter_reference_c=control.reference_temperature
        args.meter_thermal_ready=True
        args.meter_last_temperature_c=control.info['meter_conditioning']['temperature_after_calibration']['temperature_c']
        field('Internal temperature (C)',args.meter_last_temperature_c)
        field('Thermal reference (C)',args.meter_reference_c)
        print('  Meter prepared. Temperature is checked again before each capture; no TLS/acquisition started.')
        return True
    except (OSError,ValueError,RuntimeError) as exc:
        args.meter_thermal_ready=False
        print('  Meter preparation stopped: '+str(exc))
        return False
    finally:
        if control.directory.is_dir():
            control.stop()
            field('Thermal preparation log',control.directory/'capture.json')


def prepare_server(scenario, args, directory, index=1):
    case, group = scenario[1:3]
    pair_case = case in ('mtc-landmark-unavailable', 'mtc-reconnect', 'mtc-coverage-reconnect',
                         'mtc-landmark-expired', 'mtc-landmark-corrupted')
    if pair_case and group != 'X25519MLKEM768':
        raise ValueError('MTC pair cases require X25519MLKEM768')
    mounts = []
    extra = []
    metadata = {}
    selected=selected_fixture(args)
    if pair_case and not selected:
        raise ValueError('MTC pair cases require a pinned signature bundle with a server pair')
    if selected:
        folder,manifest,selection=selected
        fixture_folder=folder if pair_case else folder/('x509' if case=='x509' else case)
        if case=='x509':
            from x509_depths import ensure_depth
            depth=getattr(args,'x509_depth',2)
            fixture_folder,_=ensure_depth(args,ROOT,folder,depth,create=False)
            extra+=['--x509-depth',str(depth)]
            omit=getattr(args,'x509_omit_intermediate',None)
            if omit is not None:
                if omit>depth-2:raise ValueError('Selected intermediate does not exist at this depth')
                extra+=['--x509-omit-intermediate',str(omit)]
            metadata.update(x509_depth=depth,x509_omit_intermediate=omit,
                x509_fixture_folder=str(fixture_folder),
                x509_fixture_manifest_sha256=hashlib.sha256((fixture_folder/'verification_certs/manifest.json').read_bytes()).hexdigest())
        mounts += ['-v',str(fixture_folder)+':/fixtures:ro']
        extra += ['--signature',selection.name,'--sigalg',selection.sigalg,'--generated-credentials']
        if case!='x509':
            if pair_case:
                if (manifest.get('server_pair_checkpoint_range') != 'exact' or
                        'trust.bin' not in manifest.get('files',{})):
                    raise ValueError('Pinned signature bundle has no matching Landmark checkpoint')
                if case == 'mtc-coverage-reconnect' and (
                        manifest.get('fixture_variant') != 'two-leaf-a2' or
                        manifest.get('source_checkpoint_tree_size') != 2 or
                        not manifest.get('a2_landmark_certificate_sha256')):
                    raise ValueError('A2 requires the pinned two-leaf ML-DSA fixture bundle')
                standalone_cert=('mtc-standalone-a2/server.pem' if case=='mtc-coverage-reconnect'
                                 else 'mtc-standalone/server.pem')
                landmark_cert=('mtc-landmark-a2/server.pem' if case=='mtc-coverage-reconnect'
                               else 'mtc-landmark/server.pem')
                extra += ['--mtc-cert',standalone_cert,
                          '--mtc-key','server-key.pem',
                          '--mtc-id',manifest['mtc_ids']['mtc-standalone'],
                          '--mtc-standalone-trust','authority.mca2',
                          '--mtc-landmark-id',manifest['mtc_ids']['mtc-landmark'],
                          '--mtc-landmark-trust','trust.bin',
                          '--mtc-landmark-cert',landmark_cert,
                          '--mtc-landmark-key','server-key.pem',
                          '--mtc-ca','ca.pem','--mtc-ca-root','root.pem']
                metadata['mtc_server_pair']=True
                metadata['mtc_pair_trust_sha256']=manifest['files']['trust.bin']
            else:
                extra += ['--mtc-cert','server.pem','--mtc-key','server-key.pem','--mtc-id',manifest['mtc_ids'][case]]
        key=(fixture_folder/'verification_certs/server-key.pem' if case=='x509' else
             folder/'server-key.pem' if pair_case else folder/(case+'/server-key.pem'))
        cache=getattr(args,'campaign_key_checks',None)
        cache_key=(str(key),hashlib.sha256(key.read_bytes()).hexdigest(),
                   manifest['server_spki_sha256'],selection.name,args.image)
        if cache is not None and cache_key in cache:
            key_check=dict(cache[cache_key],reused_within_campaign=True)
        else:
            key_check=checked_container_key(args,key,manifest['server_spki_sha256'],selection.name)
            if cache is not None:
                # Image identity may have been pinned during the first check.
                cache_key=cache_key[:-1]+(args.image,)
                cache[cache_key]=dict(key_check)
        metadata.update(signature=selection.name,signature_roles=manifest['roles'],signature_bundle=str(folder),
                        signature_manifest_sha256=hashlib.sha256((folder/'manifest.json').read_bytes()).hexdigest(),
                        signature_key_check=key_check)
    elif case == 'x509':
        fixtures, created = ensure_suite(ROOT, args.fixtures)
        # Freeze the chosen suite for this menu session; do not rotate credentials
        # silently between classical/hybrid repetitions when a suite expires.
        args.fixtures = fixtures
        mounts += ['-v', str(fixtures) + ':/fixtures:ro']
        metadata.update(fixtures=str(fixtures), new_isolated_suite=created,
                        manifest_sha256=hashlib.sha256(
                            (fixtures / 'verification_certs/manifest.json').read_bytes()).hexdigest())
    else:
        landmark = case == 'mtc-landmark'
        public = ROOT / ('host/mtc_network_landmark' if landmark else 'host/mtc_network')
        manifest = json.loads((public / 'manifest.json').read_text())
        check_window(manifest)
        pem = (public / 'server.pem').read_bytes()
        if (hashlib.sha256(pem).hexdigest() != manifest['server_certificate_sha256_pem'] or
                hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.decode('ascii'))).hexdigest() !=
                manifest['server_certificate_sha256_der']):
            raise ValueError('MTC certificate differs from the pinned public manifest')
        authority_manifest = json.loads((ROOT / 'host/mtc_network/manifest.json').read_text())
        authority_header = ROOT / 'firmware/wolfSSL_TLS13/mtc_core/mtc_network_fixture.h'
        if hashlib.sha256(authority_header.read_bytes()).hexdigest() != authority_manifest['firmware_material_sha256']:
            raise ValueError('MTC public authority header does not match its manifest')
        if landmark:
            for material, expected in (
                    (public / 'trusted-subtrees.mts1', manifest['mts1_sha256']),
                    (ROOT / 'firmware/wolfSSL_TLS13/mtc_core/mtc_network_landmark_fixture.h',
                     manifest['firmware_landmark_material_sha256'])):
                if hashlib.sha256(material.read_bytes()).hexdigest() != expected:
                    raise ValueError('Landmark public material changed')
        key = args.landmark_key if landmark else args.standalone_key
        key = key.expanduser().resolve() if key else find_matching_source_key(manifest, args.openssl)
        if key is None:
            raise ValueError('Matching MTC key missing; supply --standalone-key or --landmark-key')
        public_hash, version = checked_public_key(key, args.openssl, manifest['server_spki_sha256'])
        folder = 'mtc-network-landmark' if landmark else 'mtc-network'
        mounts += ['-v', str(public) + ':/fixtures/' + folder + ':ro',
                   '-v', str(key) + ':/fixtures/keys/server-key.pem:ro']
        extra = ['--mtc-cert', folder + '/server.pem', '--mtc-key', 'keys/server-key.pem',
                 '--mtc-id', manifest['server_credential_id']]
        metadata.update(public_manifest_sha256=hashlib.sha256((public / 'manifest.json').read_bytes()).hexdigest(),
                        server_spki_sha256=public_hash, key_match_openssl_version=version)
    image_hint = args.image
    saved_image = ROOT / 'artifacts/image/image-id.txt'
    if not image_hint and saved_image.is_file():
        image_hint = saved_image.read_text().strip()
    image = require_local_image(image_hint or 'mt-tls-lab:local')
    name = 'stm32-measure-' + uuid.uuid4().hex[:12]
    results = ROOT / 'artifacts/results'
    results.mkdir(parents=True, exist_ok=True)
    firmware_id = 'sha256:' + hashlib.sha256(args.elf.read_bytes()).hexdigest()
    attempt_id = directory.name + f'-a{index:04d}'
    if getattr(args, 'campaign', None) is not None:
        attempt_id = campaign_attempt_id(args.campaign['campaign_id'], index, args.warmups,
                                         getattr(args, 'campaign_artifact_label', None))
    command = ['docker', 'run', '--rm', '--init', '--stop-timeout', '5', '--name', name,
               '-p', '127.0.0.1:4443:4443', '-e', 'LAB_IMAGE_ID=' + image, *mounts,
               '-v', str(results) + ':/results', image, '--case', case, '--group', group,
               '--scenario', scenario[3], '--run-id', attempt_id, '--firmware-id', firmware_id,
               '--repetitions', '1', '--attempt-timeout', str(args.attempt_timeout), *extra]
    campaign_container = getattr(args, 'campaign_container', None)
    if campaign_container is not None:
        command, name = campaign_container.command(command, name, image)
        metadata['campaign_container'] = name
    metadata.update(image_id=image, firmware_elf=str(args.elf), firmware_id=firmware_id,
                    flashed_bytes_verified=False)
    return command, name, results, attempt_id, metadata


def run_menu():
    global _shutdown_args
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port')
    parser.add_argument('--x509-depth',type=int,choices=(2,3,4),default=3,
                        help='total X.509 chain certificates including root and server; default 3; MTC unchanged')
    parser.add_argument('--x509-omit-intermediate',type=int,choices=(1,2),
                        help='negative X.509 test: omit intermediate indexed from the server (1 = nearest)')
    parser.add_argument('--check-x509-depths',action='store_true',
                        help='Docker loopback TLS checks for D=2/3/4 and omitted intermediates; no board or meter')
    parser.add_argument('--calibrate-sync',action='store_true',
                        help='separate 12-second CPU arithmetic/NOP synchronization experiment; no TLS; provisional fit only')
    parser.add_argument('--sync-calibration',type=Path,
                        help='explicit calibration.json for empirical phase-window adjustment; raw results are retained')
    parser.add_argument('--no-auto-sync',action='store_true',
                        help='skip automatic calibration discovery/acquisition; preserve unadjusted phase estimates')
    parser.add_argument('--legacy-reset', action='store_true', help='use the historical one-selection workflow')
    parser.add_argument('--warmups', type=int, default=5)
    parser.add_argument('--handshakes', type=int, default=30, help='measured attempts, never replacement retries')
    parser.add_argument('--network-mtu', type=int, choices=(1280, 1500),
                        help='isolated Docker bridge-to-server MTU experiment')
    parser.add_argument('--network-rtt-ms', type=int, choices=(0, 50, 100, 150, 200, 250, 300))
    parser.add_argument('--network-down-kbps', type=int,
                        help='proxy-to-client application relay pace in kbit/s')
    parser.add_argument('--network-up-kbps', type=int,
                        help='proxy-to-server application relay pace in kbit/s')
    parser.add_argument('--network-queue-limit-packets', type=int, default=1000,
                        help='netem delay queue limit in packets; default 1000')
    parser.add_argument('--network-tools-image',
                        help='existing immutable sha256 image built from docker/Dockerfile.mtu-rtt')
    parser.add_argument('--handshake-timeout', type=float, default=30,
                        help='target total attempt and between-attempt GO timeout, seconds (1..300)')
    parser.add_argument('--campaign-id', help='16 hexadecimal characters; otherwise generate a fresh ID')
    parser.add_argument('--scenario-choice', type=int, choices=range(1,19),
                        help='run one campaign using firmware scenario ID 1..18, then exit')
    parser.add_argument('--no-marker', action='store_true', help='campaigns: leave PF13 low')
    parser.add_argument('--baud', type=int, default=115200)
    parser.add_argument('--board-wait', type=float, default=60)
    parser.add_argument('--attempt-timeout', type=float, default=300)
    parser.add_argument('--image')
    parser.add_argument('--elf', type=Path, default=ROOT / 'firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf')
    parser.add_argument('--fixtures', type=Path)
    parser.add_argument('--standalone-key', type=Path)
    parser.add_argument('--landmark-key', type=Path)
    parser.add_argument('--openssl', default='openssl')
    # The operator already confirmed the offline prerequisites on this board.
    parser.add_argument('--mode8-verified', action='store_true', default=True,
                        help=argparse.SUPPRESS)
    parser.add_argument('--mode12-verified', action='store_true', default=True,
                        help=argparse.SUPPRESS)
    parser.add_argument('--no-meter', '--functional-only', dest='functional_only',
                        action='store_true',
                        help='save TLS reports, target timing, UART/TCP logs and PCAP without opening a meter')
    parser.add_argument('--meter-backend', choices=('stlink-v3pwr', 'external'), default='stlink-v3pwr')
    parser.add_argument('--meter-port', help='STLINK-V3PWR PWR VCP, distinct from the board UART')
    parser.add_argument('--meter-reference-c',type=float,help='internal sensor reference from an already settled meter')
    parser.add_argument('--meter-cooldown-max-seconds',type=float,default=600,
                        help='maximum additional wait for temperature stability, default 600 s')
    parser.add_argument('--meter-settle-seconds',type=float,default=180,
                        help='initial V3PWR warm-up before acquisition; 0..1800 s, default 180; calib still runs')
    parser.add_argument('--meter-rate', type=int, choices=(1000, 2000, 5000, 10000, 20000), default=20000,
                        help='V3PWR ASCII samples per second; default 20000, maximum 20000')
    parser.add_argument('--sync-gpio', action='store_true',
                        help='legacy: optional PF13-to-TGI synchronization; campaigns detect it automatically')
    parser.add_argument('--manual-reset', dest='auto_reset', action='store_false', default=True,
                        help='disable automatic V3PWR target power cycle before each TLS attempt')
    parser.add_argument('--verbose', action='store_true')
    parser.add_argument('--signature',choices=[p.name for p in CAMPAIGN_PROFILES],default=PROFILES[0].name)
    parser.add_argument('--signature-fixtures',type=Path,
                        help='isolated bundle; otherwise reuse the last prepared bundle')
    parser.add_argument('--mt-source',type=Path,help='MT encoder sources mounted read-only in Docker; detected automatically')
    parser.add_argument('--prepare-signatures',choices=('all','selected','ml-dsa','ml-dsa-a2','all-a2'),
                        help='prepare/reuse credentials through Docker and install the public header; no device or TLS access')
    args = parser.parse_args()
    _shutdown_args=args
    if args.baud not in SWEEP_BAUDS:
        parser.error('--baud must be 115200, 230400, 460800 or 921600')
    if args.meter_reference_c is not None and not math.isfinite(args.meter_reference_c):
        parser.error('--meter-reference-c must be finite')
    if not math.isfinite(args.meter_cooldown_max_seconds) or not 0 <= args.meter_cooldown_max_seconds <= 1800:
        parser.error('--meter-cooldown-max-seconds must be between 0 and 1800')
    if not math.isfinite(args.meter_settle_seconds) or not 0 <= args.meter_settle_seconds <= 1800:
        parser.error('--meter-settle-seconds must be between 0 and 1800')
    if args.legacy_reset:
        if args.x509_omit_intermediate:parser.error('Intermediate omission requires generated campaign fixtures')
        args.x509_depth=2
    network_options = (args.network_mtu, args.network_rtt_ms, args.network_tools_image,
                       args.network_down_kbps, args.network_up_kbps)
    if any(value is not None for value in network_options):
        if not all(value is not None for value in network_options[:3]):
            parser.error('Network experiment requires --network-mtu, --network-rtt-ms and --network-tools-image')
        if (args.network_down_kbps is None) != (args.network_up_kbps is None):
            parser.error('Rate experiment requires both --network-down-kbps and --network-up-kbps')
        if args.network_down_kbps is not None and not all(
                1 <= value <= 1000000 for value in
                (args.network_down_kbps, args.network_up_kbps)):
            parser.error('Network rates must be 1..1000000 kbit/s')
        if not 1 <= args.network_queue_limit_packets <= 10000:
            parser.error('Network queue limit must be 1..10000 packets')
        if args.network_down_kbps is not None and args.network_rtt_ms != 0:
            parser.error('Rate shaping currently requires --network-rtt-ms 0')
        if args.legacy_reset or args.calibrate_sync or args.prepare_signatures or args.scenario_choice not in (11,12,13):
            parser.error('Network experiment requires a single mode-14 X.509/Standalone/Landmark campaign')
        if not args.functional_only:
            parser.error('Network experiment measures TLS time; use --no-meter')
        try:
            args.network_tools_image = require_local_image(args.network_tools_image)
        except ValueError as exc:
            parser.error(str(exc))
    if args.calibrate_sync and (args.legacy_reset or args.prepare_signatures or args.functional_only):
        parser.error('--calibrate-sync requires campaign firmware and an enabled V3PWR meter')
    if args.sync_calibration and (args.legacy_reset or args.calibrate_sync or args.prepare_signatures or args.functional_only):
        parser.error('--sync-calibration requires a TLS campaign with automatic current capture')
    if args.sync_calibration and args.no_auto_sync:
        parser.error('Choose --sync-calibration or --no-auto-sync, not both')
    try:
        restore_bundle(args, ROOT)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.prepare_signatures:
        if args.legacy_reset:parser.error('Credential preparation uses campaign profiles; omit --legacy-reset')
        try:
            if not prepare_credentials(args, ROOT, args.prepare_signatures):
                build_instructions(args, ROOT)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            print('  Credential preparation failed: '+str(exc))
            return 1
        return 0
    if args.check_x509_depths:
        if args.legacy_reset or args.calibrate_sync:parser.error('Depth checks use generated profiles without hardware')
        try:
            try:
                source,_,_=selected_fixture(args)
            except (OSError,ValueError,KeyError,TypeError):
                prepare_credentials(args,ROOT,'all')
                source,_,_=selected_fixture(args)
            from x509_depths import check_depths
            check_depths(args,ROOT,source)
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
            print('  X.509 depth verification failed: '+str(exc));return 1
        return 0
    if args.legacy_reset and args.scenario_choice:
        parser.error('--scenario-choice is a campaign option; use the legacy interactive menu instead')
    if args.legacy_reset and signature_profile(args.signature).id:
        parser.error('Signature selection is supported by campaigns only')
    if not args.legacy_reset:
        from campaign_protocol import request
        try:
            request('00'*8, args.campaign_id or '01'*8, args.scenario_choice or 1,
                    args.warmups, args.handshakes, int(args.handshake_timeout*1000), not args.no_marker)
            if not math.isfinite(args.handshake_timeout):
                raise ValueError('Handshake timeout must be finite')
        except (ValueError, OverflowError) as exc:
            parser.error(str(exc))
        if not args.calibrate_sync:
            if args.scenario_choice in (11, 12, 13, 14, 15, 16, 17, 18):
                try:
                    selected=local_credentials(args)
                    if selected is None:
                        raise ValueError('Selected MTC campaign requires a pinned signature bundle')
                    if args.scenario_choice==16 and (
                            selected[1].get('fixture_variant')!='two-leaf-a2' or
                            selected[1].get('source_checkpoint_tree_size')!=2 or
                            not selected[1].get('a2_landmark_certificate_sha256')):
                        raise ValueError('A2 requires the two-leaf ML-DSA credential bundle')
                    require_firmware_material(args)
                except (OSError, ValueError, KeyError, TypeError) as exc:
                    print('  Pinned MTC campaign preparation failed: '+str(exc))
                    return 1
                print('  Reusing the pinned MTC credentials and their public material in the selected ELF.')
            else:
                print('  Preparing/reusing all signature profiles and X.509 D=2/3/4 before device setup.')
                try:
                    generated=prepare_credentials(args, ROOT, 'all')
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                    print('  Credential preparation failed: '+str(exc))
                    return 1
                if generated:
                    print('  Build and flash the new public material before restarting; no TLS campaign started.')
                    return 0
        args.auto_reset = False
        print('  CAMPAIGNS: automatic current capture after PF13/TGI detection; manual fallback.')
    if (not math.isfinite(args.board_wait) or args.board_wait <= 0 or
            not math.isfinite(args.attempt_timeout) or args.attempt_timeout <= 0):
        parser.error('Timeouts must be finite and positive')
    args.elf = args.elf.expanduser().resolve()
    if args.fixtures:
        args.fixtures = args.fixtures.expanduser().resolve()
    try:
        from serial.tools import list_ports
    except ImportError:
        parser.error('Use the existing Python environment with pyserial; no installation performed')
    artifacts = ROOT / 'artifacts'
    if artifacts.is_symlink() or (artifacts / 'scenario-menu.lock').is_symlink():
        parser.error('Artifacts directory and menu lock must not be symbolic links')
    artifacts.mkdir(exist_ok=True)
    with (artifacts / 'scenario-menu.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error('Close the other stm32-lab/measurement menu first')
        if not configure_meter_at_startup(args, list_ports):
            return 0
        if args.calibrate_sync:
            if args.functional_only or args.meter_backend!='stlink-v3pwr' or not args.meter_port:
                print('  Calibration requires the V3PWR PWR port; no-meter/manual mode cannot calibrate.')
                return 1
            if not power_on_vout(args,artifacts):return 1
            directory=artifacts/'calibration'/('sync-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6])
            directory.mkdir(mode=0o700,parents=True,exist_ok=False)
            from sync_calibration import run_calibration
            return run_calibration(args,directory,MeasurementBridge(directory,args),list_ports,confirm_vout_power_on)
        from automatic_sync import automatic_sync_setup
        automatic_sync_setup(args,artifacts,MeasurementBridge,list_ports,power_on_vout,confirm_vout_power_on)
        while True:
            section('TLS CAMPAIGNS - firmware mode 14' if not args.legacy_reset else
                    'RESET-DRIVEN TLS MENU - firmware mode 14')
            print('  ACTIVE CONFIGURATION')
            automatic_reset = args.legacy_reset and args.auto_reset and not args.functional_only and args.meter_backend == 'stlink-v3pwr'
            field('Board reset', 'Not used between campaigns' if not args.legacy_reset else
                  ('Automatic V3PWR power cycle before capture' if automatic_reset else
                   'Manual - reset the board for each new attempt'))
            if not args.legacy_reset:
                field('Attempts', f'{args.warmups} warmups + {args.handshakes} measured; no replacement retries')
                field('Authentication signature',args.signature)
                field('X.509 chain depth','D='+str(args.x509_depth)+' (root included; MTC unaffected)')
                field('Current sample rate',str(args.meter_rate)+' Hz (when automatic capture is available)')
            if not args.legacy_reset:
                print('  Current capture: automatic after PF13/TGI probe, otherwise manual. VOUT control available.'
                      if not args.functional_only else
                      '  NO METER: manual capture only; instrument ports are not opened.')
            elif args.functional_only:
                print('  NO METER: TLS evidence and available timing are saved; energy is not acquired.')
            else:
                field('Energy synchronization', 'GPIO optional; software fallback' if args.sync_gpio else 'Software (total acquisition)')
            if not args.functional_only and args.meter_backend=='stlink-v3pwr':
                reference=getattr(args,'meter_reference_c',None)
                field('Meter thermal reference',str(reference)+' C (internal)' if reference is not None else
                      'Pending; initial settling '+str(args.meter_settle_seconds)+' s before capture')
                field('Thermal stability','Range <=0.5 C, trend <=0.2 C/min over 90 s; limit '+str(args.meter_cooldown_max_seconds)+' s')
                print('  Thermal checks/calib run before every capture; they do not guarantee loss-free acquisition.')
            print('\n  RUN A CAMPAIGN')
            for number, (label, _) in enumerate(MEASUREMENT_OPTIONS, 1):
                print(f'  {number:2}. {label}')
            if not args.legacy_reset:
                print('\n  CAMPAIGN SETTINGS')
                print('   a. Select authentication signature (server, MTC authority/cofirmants)')
                print('   d. Select X.509 chain depth (2 / 3 / 4)')
                print('   g. Prepare/reuse signature credentials and show firmware build commands')
            print('\n  DEVICES AND POWER')
            print('   u. Device setup / switch meter mode')
            print('   o. Check / power on VOUT')
            print('   p. Power off VOUT')
            print('   t. Check temperature / prepare meter (no TLS)')
            if args.legacy_reset:
                print('   s. Toggle optional GPIO synchronization')
                print('   r. Toggle automatic target reset')
            print('\n  MAINTENANCE AND EXIT')
            print('   c. Clear campaign data (keep calibration and fixtures)')
            print('   x. Clear ALL artifacts (including calibration and fixtures), then exit')
            print('   q. Quit')
            selected = '1' if args.scenario_choice else ask('\n  Select an option > ').lower()
            if selected=='d' and not args.legacy_reset:
                value=ask('  Total X.509 chain depth [2 / 3 / 4; Enter = back]: ')
                if value in ('2','3','4'):args.x509_depth=int(value)
                continue
            if not args.legacy_reset and selected in ('s','r'):
                print('  Campaigns detect PF13/TGI automatically; reset between campaigns is disabled.')
                continue
            if selected == 'q':
                if not args.functional_only and args.meter_backend == 'stlink-v3pwr' and args.meter_port:
                    answer = ask('  Power off VOUT before exiting? [y/N/b = back] ').lower()
                    if answer == 'b':
                        continue
                    if answer in ('y', 'yes'):
                        if not power_off_vout(args, artifacts):
                            continue
                    else:
                        print('  Exiting without changing VOUT.')
                return 0
            if selected=='a' and not args.legacy_reset:
                for number,p in enumerate(CAMPAIGN_PROFILES,1):print(f'  {number:2}. {p.name}')
                value=ask('  Signature number [Enter = back]: ')
                if value.isdigit() and 1<=int(value)<=len(CAMPAIGN_PROFILES):args.signature=CAMPAIGN_PROFILES[int(value)-1].name
                continue
            if selected=='g' and not args.legacy_reset:
                print('   1. All signatures including P-256 (recommended: provision once)')
                print('   2. Selected signature only: '+args.signature)
                scope=ask('  Credential scope [1 / 2 / b = back; Enter = 1]: ').lower()
                if scope not in ('','1','2'):
                    continue
                try:
                    if not prepare_credentials(args, ROOT, 'selected' if scope=='2' else 'all'):
                        build_instructions(args, ROOT)
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                    print('  Credential preparation failed: '+str(exc))
                continue
            if selected == 't':
                prepare_meter_thermal(args,artifacts)
                continue
            if selected == 'p':
                power_off_vout(args, artifacts)
                continue
            if selected == 'o':
                power_on_vout(args, artifacts)
                continue
            if selected == 'r':
                args.auto_reset = not args.auto_reset
                print('  Automatic V3PWR target reset ' + ('enabled.' if args.auto_reset else 'disabled.'))
                continue
            if selected == 's':
                args.sync_gpio = not args.sync_gpio
                print('  Optional GPIO synchronization ' + ('enabled.' if args.sync_gpio else 'disabled.'))
                continue
            if selected == 'u':
                args.functional_only = False
                args.meter_thermal_ready=False
                args.meter_reference_c=None
                args.port = args.meter_port = None
                if getattr(args,'sync_calibration_auto',False):
                    args.sync_calibration=None
                    args.sync_calibration_auto=False
                if not configure_meter_at_startup(args, list_ports):
                    return 0
                automatic_sync_setup(args,artifacts,MeasurementBridge,list_ports,power_on_vout,confirm_vout_power_on)
                continue
            if selected in ('c', 'x'):
                try:
                    cleared = clean_artifacts(artifacts, lock, everything=selected == 'x')
                except (OSError, ValueError) as exc:
                    print('  Cleanup stopped; some artifacts may remain: ' + str(exc))
                    if selected == 'x':
                        return 1  # Full cleanup may have invalidated cached fixture/calibration paths.
                    continue
                if cleared and selected == 'x':
                    print('  Restart stm32-measure to prepare fresh credentials and calibration.')
                    return 0
                continue
            if not selected.isdigit() or not 1 <= int(selected) <= len(MEASUREMENT_OPTIONS):
                continue
            choice = int(selected)
            label, runtime_choice = MEASUREMENT_OPTIONS[choice - 1]
            if args.scenario_choice:
                runtime_choice = args.scenario_choice
                label = SCENARIOS[runtime_choice-1][0]
            scenario = SCENARIOS[runtime_choice - 1]
            field('Campaign X.509 depth','D='+str(args.x509_depth) if scenario[1]=='x509' else 'Not applicable (MTC)')
            if scenario[1]=='x509' and args.x509_omit_intermediate and args.x509_omit_intermediate>args.x509_depth-2:
                print('  This depth has no intermediate at the requested omission index.')
                if args.scenario_choice:return 1
                continue
            if args.x509_omit_intermediate and scenario[1]!='x509':
                print('  Intermediate omission is an X.509-only test; choose X.509 or omit the flag.')
                if args.scenario_choice:return 1
                continue
            if not args.legacy_reset:
                try:
                    local_credentials(args)
                except (OSError,ValueError,KeyError,TypeError) as exc:
                    if args.scenario_choice in (11, 12, 13):
                        print('  Pinned baseline credentials failed validation: '+str(exc))
                        return 1
                    try:
                        generated=prepare_credentials(args, ROOT,
                            'ml-dsa-a2' if scenario[1]=='mtc-coverage-reconnect' else 'all')
                        if generated:
                            print('  New public material requires a firmware build and flash; no TLS campaign started.')
                            if args.scenario_choice:return 2
                            continue
                    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
                        print('  Credential preparation failed: '+str(exc))
                        if args.scenario_choice:return 1
                        continue
                try:
                    if scenario[1] not in ('mtc-landmark-unavailable', 'mtc-reconnect', 'mtc-coverage-reconnect',
                                           'mtc-landmark-expired', 'mtc-landmark-corrupted'):
                        install_public_header(args, ROOT)
                    if not args.elf.is_file():raise ValueError('Mode-14 ELF missing; build/flash once and select it with --elf')
                    require_firmware_material(args)
                    if scenario[1]=='x509':
                        from x509_depths import ensure_depth
                        profile_folder,_,_=selected_fixture(args)
                        ensure_depth(args,ROOT,profile_folder,args.x509_depth,create=False)
                except (OSError,ValueError,KeyError,TypeError) as exc:
                    print('  Firmware preparation required: '+str(exc))
                    build_instructions(args, ROOT)
                    if args.scenario_choice:return 1
                    continue
            elif not args.elf.is_file():
                print('  Build and flash the mode-14 Release firmware once; ELF is missing.')
                continue
            run_id = 'measure-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:6]
            if not args.legacy_reset:
                args.current_campaign_id = (args.campaign_id or uuid.uuid4().hex[:16]).lower()
                args.campaign_artifact_label = campaign_label(scenario[1], scenario[2], signature_profile(args.signature).name)
                run_id = campaign_name(args.current_campaign_id, args.campaign_artifact_label)
            directory = artifacts / 'measurement' / run_id
            try:
                directory.mkdir(mode=0o700, parents=True, exist_ok=False)
            except FileExistsError:
                parser.error('Campaign/run directory already exists; choose a new ID to preserve evidence')
            args.runtime_choice = runtime_choice
            args.runtime_power_capture = None
            bridge = MeasurementBridge(directory, args)
            if not args.legacy_reset:
                from campaign_run import run_campaign
                try:selected_fixture(args)
                except (OSError,ValueError,KeyError) as exc:
                    print('  Signature preparation required: '+str(exc))
                    if args.scenario_choice:return 1
                    continue
                if not args.functional_only and args.meter_backend == 'stlink-v3pwr':
                    if not power_on_vout(args, artifacts):
                        if args.scenario_choice:
                            return 1
                        continue
                status = run_campaign(args, bridge, directory, scenario, prepare_server, list_ports)
                if args.scenario_choice:
                    return status
                continue
            record = dict(schema=1, kind='reset-driven-tls-measurement', selected_option=choice,
                          selected_profile=label, runtime_choice=runtime_choice,
                          scenario=scenario[3], group=scenario[2],
                          meter_backend='none' if args.functional_only else args.meter_backend, target_energy_j=None,
                          energy_status='not_requested' if args.functional_only else 'pending',
                          energy_acquired_by_runner=False, power_capture_preserved=False,
                          current_samples_acquired_by_runner=False,
                          gpio_sync_requested=args.sync_gpio,
                          automatic_reset_requested=args.auto_reset,
                          target_tested_by_agent=False, client_verdict=None)
            try:
                with args.elf.open('rb') as source, (directory / 'firmware.elf').open('xb') as target:
                    shutil.copyfileobj(source, target)
                (directory / 'firmware.elf').chmod(0o600)
                record['preserved_firmware_elf'] = str(directory / 'firmware.elf')
                record['operator_mode8_confirmation'] = args.mode8_verified
                record['operator_mode8_confirmation_source'] = 'Prior operator confirmation on this board'
                record['operator_mode12_confirmation'] = args.mode12_verified
                record['operator_mode12_confirmation_source'] = 'Prior operator confirmation on this board'
                record['source_sha256'] = {
                    name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                    for name in ('bin/stm32-measure', 'host/reset_measurement_menu.py',
                                 'host/runtime_control.py', 'host/measurement_capture.py',
                                 'host/stlink_v3pwr.py',
                                 'host/stlink_ports.py',
                                 'host/gpio_sync.py', 'host/board_reset.py',
                                 'host/scenario_menu.py', 'host/uart_tcp_bridge.py',
                                 'host/uart_frames.py', 'host/session_control.py',
                                 'firmware/wolfSSL_TLS13/Core/Src/main.c',
                                 'firmware/wolfSSL_TLS13/tls13_lab/lab_runtime.c',
                                 'firmware/wolfSSL_TLS13/tls13_lab/lab_runtime.h',
                                 'firmware/wolfSSL_TLS13/tls13_lab/lab_energy_config.h',
                                 'firmware/wolfSSL_TLS13/tls13_lab/lab_energy.c',
                                 'firmware/wolfSSL_TLS13/tls13_lab/lab_energy.h',
                                 'firmware/wolfSSL_TLS13/tls13_lab/lab_trace.c',
                                 'firmware/wolfSSL_TLS13/tls13_lab/lab_trace.h',
                                 'firmware/wolfSSL_TLS13/tls13_lab/uart_tls_time.c',
                                 'firmware/wolfSSL_TLS13/tls_verification_tests/test_tls_verification.c',
                                 'firmware/wolfSSL_TLS13/hybrid_tests/test_tls_hybrid.c',
                                 'firmware/wolfSSL_TLS13/mtc_core/mtc_network_client.c',
                                 'firmware/wolfSSL_TLS13/Core/Inc/user_settings.h')}
                command, name, results, attempt_id, preparation = prepare_server(scenario, args, directory)
                preserved_hash = hashlib.sha256((directory / 'firmware.elf').read_bytes()).hexdigest()
                if preparation['firmware_id'] != 'sha256:' + preserved_hash:
                    raise ValueError('ELF changed during preparation; no TLS attempt started')
                record['preparation'] = preparation
                print('  One firmware build supports every listed option. Do not rebuild between options.')
                if not args.functional_only and args.meter_backend == 'external':
                    print('  Start acquisition in the meter software before continuing.')
                    print('  Capture idle baseline, the complete run, and idle after the run.')
                    if ask('  [Enter] Acquisition started / [b] Back: ').lower() == 'b':
                        continue
                port_metadata = args.startup_usb_roles
                record['usb_port_roles'] = port_metadata
                record['startup_port_identity_checks'] = args.startup_port_probe_diagnostics
                if not args.functional_only and args.meter_backend == 'stlink-v3pwr' and not args.port:
                    print('  Select the BOARD UART explicitly; the meter exposes another VCP.')
                    for candidate in board_uart_candidates(list(list_ports.comports()), port_metadata):
                        print('  ' + candidate.device + '  ' + str(candidate.description) +
                              '  ' + str(candidate.hwid))
                    args.port = ask('  Board UART path (not the meter PWR port): ')
                    if not args.port:
                        raise ValueError('Board UART path is required when using the meter')
                port = wait_for_board(args, list_ports)
                if port is None:
                    raise ValueError('Board UART unavailable')
                if not args.functional_only and args.meter_backend == 'stlink-v3pwr':
                    current_ports = list(list_ports.comports())
                    if args.meter_port not in {p.device for p in current_ports}:
                        raise ValueError('Meter disconnected; restart the menu to detect it or select no-meter mode')
                    identify_ports(current_ports, port_metadata, port, args.meter_port)
                    if not args.meter_port or Path(args.meter_port).resolve() == Path(port).resolve():
                        raise ValueError('Meter PWR port must be explicit and different from the board UART')
                    print('  Close/release the meter GUI. VOUT will be checked before the target run.')
                    print('  Current capture uses VOUT; AUX consumption is not measured.')
                    args.runtime_power_capture = STLinkCapture(directory / 'power', args.meter_port,
                                                              args.meter_rate,
                                                              trigger_mode='hardware' if args.sync_gpio else 'software',
                                                              settle_seconds=0 if getattr(args,'meter_thermal_ready',False) else args.meter_settle_seconds,
                                                              reference_temperature=args.meter_reference_c,
                                                              cooldown_seconds=args.meter_cooldown_max_seconds)
                    supply = args.runtime_power_capture.prepare(confirm_power_on=confirm_vout_power_on)
                    field('Meter VOUT', supply['vout_state_after_prepare'])
                    field('VOUT reference (V)', supply['voltage_reference_v'])
                    if supply.get('vout_enabled_by_runner'):
                        args.meter_thermal_ready=False;args.meter_reference_c=None
                        args.runtime_power_capture.reference_temperature=None
                        args.runtime_power_capture.settle_seconds=args.meter_settle_seconds
                    # Finish preparation before the attempt/TGI deadlines start.
                    args.runtime_power_capture.condition_for_measurement()
                    args.meter_reference_c=args.runtime_power_capture.reference_temperature
                    args.meter_thermal_ready=True
                if not bridge.start(port):
                    raise ValueError('Bridge unavailable; no TLS server started')
                attempt, _ = execute_attempt(command, name, attempt_id, 1, args, directory,
                                              bridge, results, scenario)
                record['attempt'] = attempt
                record['client_verdict'] = attempt.get('client_verdict')
                if args.runtime_power_capture is not None:
                    info = attempt.get('power_capture')
                    record['power_capture'] = info
                    record['current_samples_acquired_by_runner'] = bool(info and info.get('samples'))
                    record['power_capture_preserved'] = bool(info)
                    field('Current acquisition', 'COMPLETE' if info and info.get('complete') else 'INCOMPLETE')
                    field('Detailed energy', 'Analyze retained GPIO anchor; calibration pending' if
                          info and info.get('synchronization') else 'UNAVAILABLE - software acquisition only')
                if not args.functional_only and args.meter_backend == 'external':
                    print('  Stop meter acquisition and export its raw file. The TLS result is already saved.')
                    source = ask('  Power capture path [Enter = leave energy pending]: ')
                    if source:
                        verdict = record['client_verdict'] or {}
                        power = preserve_capture(directory, source, attempt.get('energy_gpio_enabled', False),
                                                 verdict.get('passed', False), attempt.get('target_trace_complete', False))
                        record['power_capture'] = power
                        record['power_capture_preserved'] = True
                        record['target_energy_j'] = power.get('energy_j')
                        field('Power capture', power['path'])
                        field('Energy status', power['status'])
                        if power.get('energy_j') is not None:
                            field('Sampled-window energy (J)', power['energy_j'])
                field('Saved run', directory / 'measurement.json')
            except (OSError, ValueError, RuntimeError) as exc:
                record['error'] = str(exc)
                print('  Run stopped: ' + str(exc))
            finally:
                bridge.stop()
                meter = args.runtime_power_capture
                if meter is not None and meter.directory.is_dir():
                    try:
                        record['power_capture'] = meter.stop()
                        record['current_samples_acquired_by_runner'] = bool(record['power_capture'].get('samples'))
                        record['power_capture_preserved'] = True
                    except Exception as exc:
                        record['power_capture_error'] = str(exc)
                record['finished_utc'] = datetime.now(timezone.utc).isoformat()
                atomic_text(directory / 'measurement.json', json.dumps(record, indent=2) + '\n')


_shutdown_args=None
_shutdown_requested=False


def main():
    global _shutdown_requested, _shutdown_args
    _shutdown_requested=False;_shutdown_args=None
    previous={kind:signal.getsignal(kind) for kind in (signal.SIGINT,signal.SIGTERM)}
    def interrupt(signum, frame):
        global _shutdown_requested
        _shutdown_requested=True
        for kind in previous:
            signal.signal(kind,signal.SIG_IGN)
        print('\nStopping safely; please wait for acquisition, port and VOUT cleanup...',flush=True)
        raise KeyboardInterrupt
    for kind in previous:
        signal.signal(kind,interrupt)
    try:
        return run_menu()
    except (KeyboardInterrupt,EOFError):
        _shutdown_requested=True
        for kind in previous:
            signal.signal(kind,signal.SIG_IGN)
        return 130
    finally:
        try:
            if _shutdown_requested:
                from graceful_shutdown import close_measurement
                close_measurement(_shutdown_args,ROOT)
                print('Measurement stopped; saved evidence is retained. Check shutdown confirmation above.',flush=True)
        finally:
            for kind,handler in previous.items():
                signal.signal(kind,handler)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt, EOFError):
        print('\nMeasurement menu stopped; saved evidence is preserved.')
        raise SystemExit(130)
