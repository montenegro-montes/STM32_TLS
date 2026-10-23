#!/usr/bin/env python3
"""One runtime-selectable firmware, one TLS attempt per reset, no debugger.

STLINK-V3PWR captures current automatically through its PWR virtual COM port.
Without instrument-to-TLS alignment, TLS-window energy remains null.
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
import ssl
import sys
import uuid

from scenario_menu import (ROOT, SCENARIOS, Bridge, ask, field, section,
                           wait_for_board, execute_attempt)
from runtime_control import RuntimeControl
from docker_preflight import require_local_image
from x509_fixture_manager import ensure_suite
from mtc_network_run import check_window
from mtc_key_lookup import checked_public_key, find_matching_source_key
from measurement_capture import preserve_capture
from stlink_v3pwr import STLinkCapture
from stlink_ports import (macos_stlink_ports, identify_ports, v3pwr_candidates,
                          board_uart_candidates, discover_power_roles)
from prepare_run import atomic_text


# Menu positions are independent of the existing firmware protocol IDs.
MEASUREMENT_OPTIONS = (
    ('Classical X.509 / P-256', 1),
    ('Classical X.509 / SecP256r1MLKEM768', 6),
    ('MTC standalone / P-256', 7),
    ('MTC standalone / SecP256r1MLKEM768', 8),
    ('MTC landmark / P-256', 9),
    ('MTC landmark / SecP256r1MLKEM768', 10),
)


class MeasurementBridge(Bridge):
    def __init__(self, session, args):
        self.runtime_control = RuntimeControl(session / 'runtime-selection.json')
        args.runtime_control = self.runtime_control.path
        super().__init__(session, args)

    def pause_sessions(self):
        super().pause_sessions()
        self.runtime_control.revoke()


def clean_artifacts(artifacts, lock):
    """Clear generated files only, retaining the inode of the held menu lock."""
    if artifacts != ROOT / 'artifacts' or artifacts.is_symlink():
        raise ValueError('Cleanup is restricted to the repository artifacts directory')
    lock_path = artifacts / 'scenario-menu.lock'
    if lock_path.is_symlink() or not os.path.samestat(os.fstat(lock.fileno()), lock_path.stat()):
        raise ValueError('Menu lock changed; cleanup refused')
    entries = sorted((entry for entry in artifacts.iterdir() if entry != lock_path),
                     key=lambda entry: entry.name)
    section('CLEAR ARTIFACTS - permanent deletion')
    field('Directory', artifacts)
    if not entries:
        print('  No generated artifacts to remove.')
        return False
    for entry in entries:
        print('  ' + entry.name)
    print('  Deletes all listed results, measurements, logs, PCAPs, copied ELFs and generated fixtures.')
    print('  Repository firmware, host certificates/keys and Docker images are kept.')
    print('  Close any other tools writing artifacts before continuing.')
    if ask('  Type CLEAN to delete, or Enter to cancel: ') != 'CLEAN':
        print('  Cleanup cancelled.')
        return False
    for entry in entries:
        # Unlink symlinks themselves; never recurse into their targets.
        if entry.is_symlink() or not entry.is_dir():
            entry.unlink()
        else:
            shutil.rmtree(entry)
    print('  Artifacts cleared. The active menu lock is retained.')
    return True


def configure_meter_at_startup(args, list_ports):
    """Resolve the acquisition mode before any TLS scenario or server setup."""
    args.startup_usb_roles = {}
    args.startup_port_probe_diagnostics = {}
    if args.functional_only:
        section('DEVICE SETUP')
        print('  NO METER: keeping TLS evidence and available timing; no power acquisition.')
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
                print('  Instrument identity and current samples are checked again before TLS.')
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


def power_off_vout(args, artifacts):
    if args.functional_only or args.meter_backend != 'stlink-v3pwr' or not args.meter_port:
        print('  No active V3PWR selection. Use d to configure the meter first.')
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


def prepare_server(scenario, args, directory):
    case, group = scenario[1:3]
    mounts = []
    extra = []
    metadata = {}
    if case == 'x509':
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
    attempt_id = directory.name + '-a0001'
    command = ['docker', 'run', '--rm', '--init', '--stop-timeout', '5', '--name', name,
               '-p', '127.0.0.1:4443:4443', '-e', 'LAB_IMAGE_ID=' + image, *mounts,
               '-v', str(results) + ':/results', image, '--case', case, '--group', group,
               '--scenario', scenario[3], '--run-id', attempt_id, '--firmware-id', firmware_id,
               '--repetitions', '1', '--attempt-timeout', str(args.attempt_timeout), *extra]
    metadata.update(image_id=image, firmware_elf=str(args.elf), firmware_id=firmware_id,
                    flashed_bytes_verified=False)
    return command, name, results, attempt_id, metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port')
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
    parser.add_argument('--meter-rate', type=int, choices=(1000, 2000, 5000, 10000, 20000), default=10000)
    parser.add_argument('--sync-gpio', action='store_true',
                        help='optional PF13-to-TGI synchronization; fall back to software if unavailable')
    parser.add_argument('--manual-reset', dest='auto_reset', action='store_false', default=True,
                        help='disable automatic V3PWR target power cycle before each TLS attempt')
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args()
    if (args.baud <= 0 or not math.isfinite(args.board_wait) or args.board_wait <= 0 or
            not math.isfinite(args.attempt_timeout) or args.attempt_timeout <= 0):
        parser.error('Baud and finite timeouts must be positive')
    args.elf = args.elf.expanduser().resolve()
    if not args.elf.is_file():
        parser.error('Build and flash the mode-14 Release firmware once; ELF is missing')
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
            parser.error('Close the other stm32-lab/stm32-mtc/measurement menu first')
        if not configure_meter_at_startup(args, list_ports):
            return 0
        while True:
            section('RESET-DRIVEN TLS MENU - firmware mode 14')
            print('  Select a TLS option; no debugger required.')
            automatic_reset = args.auto_reset and not args.functional_only and args.meter_backend == 'stlink-v3pwr'
            field('Board reset', 'Automatic V3PWR power cycle before capture' if automatic_reset else
                  'Manual - reset the board for each new attempt')
            if args.functional_only:
                print('  NO METER: TLS evidence and available timing are saved; energy is not acquired.')
            else:
                field('Energy synchronization', 'GPIO optional; software fallback' if args.sync_gpio else 'Software (total acquisition)')
            for number, (label, _) in enumerate(MEASUREMENT_OPTIONS, 1):
                print(f'  {number:2}. {label}')
            print('   c. Clear artifacts and start fresh')
            print('   d. Device setup / switch meter mode')
            print('   p. Power off VOUT')
            print('   s. Toggle optional GPIO synchronization')
            print('   r. Toggle automatic target reset')
            print('   q. Quit')
            selected = ask('  TLS option > ').lower()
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
            if selected == 'p':
                power_off_vout(args, artifacts)
                continue
            if selected == 'r':
                args.auto_reset = not args.auto_reset
                print('  Automatic V3PWR target reset ' + ('enabled.' if args.auto_reset else 'disabled.'))
                continue
            if selected == 's':
                args.sync_gpio = not args.sync_gpio
                print('  Optional GPIO synchronization ' + ('enabled.' if args.sync_gpio else 'disabled.'))
                continue
            if selected == 'd':
                args.functional_only = False
                args.port = args.meter_port = None
                if not configure_meter_at_startup(args, list_ports):
                    return 0
                continue
            if selected == 'c':
                try:
                    if clean_artifacts(artifacts, lock):
                        # A frozen generated suite may have just been deleted.
                        if args.fixtures and args.fixtures.is_relative_to(artifacts):
                            args.fixtures = None
                except (OSError, ValueError) as exc:
                    print('  Cleanup stopped; some artifacts may remain: ' + str(exc))
                continue
            if not selected.isdigit() or not 1 <= int(selected) <= len(MEASUREMENT_OPTIONS):
                continue
            choice = int(selected)
            label, runtime_choice = MEASUREMENT_OPTIONS[choice - 1]
            scenario = SCENARIOS[runtime_choice - 1]
            run_id = 'measure-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:6]
            directory = artifacts / 'measurement' / run_id
            directory.mkdir(mode=0o700, parents=True, exist_ok=False)
            args.runtime_choice = runtime_choice
            args.runtime_power_capture = None
            bridge = MeasurementBridge(directory, args)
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
                                                              trigger_mode='hardware' if args.sync_gpio else 'software')
                    supply = args.runtime_power_capture.prepare(confirm_power_on=confirm_vout_power_on)
                    field('Meter VOUT', supply['vout_state_after_prepare'])
                    field('VOUT reference (V)', supply['voltage_reference_v'])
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


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt, EOFError):
        print('\nMeasurement menu stopped; saved evidence is preserved.')
        raise SystemExit(130)
