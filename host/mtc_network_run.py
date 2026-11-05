#!/usr/bin/env python3
"""Manual MTC standalone or landmark run: prepare by default, network only with --run.

No firmware build, flash or dependency installation is performed.
Server exit status never establishes an STM32 PASS. The UART report supplies the
client verdict and trace when it matches the confirmed boot and scenario.
"""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import ssl
import subprocess
import sys
import time
import uuid
from mtc_key_lookup import checked_public_key, find_matching_source_key
from docker_preflight import require_local_image

ROOT=Path(__file__).resolve().parents[1]
GROUPS={'P-256':'MTC_NETWORK_P256', 'SecP256r1MLKEM768':'MTC_NETWORK_HYBRID', 'X25519MLKEM768':'MTC_NETWORK_X25519_HYBRID'}


def network_scenario(profile, group):
    return ('MTC network',
            ('mtc-landmark' if profile == 'landmark' else
             'mtc-landmark-unavailable' if profile == 'landmark-unavailable' else
             'mtc-standalone'),
            group, 'valid', None, None)


def check_window(manifest):
    now=int(time.time())
    if not manifest['valid_from']<=now<=manifest['valid_until']:
        raise ValueError('Public fixture is outside its real UTC validity intersection; no historical clock fallback')
    return now


def print_client_checks(manifest,profile):
    print('\nCLIENT CHECKS - expected values, never assignments')
    for name,value in (
        ('mtc_net_done',1),('mtc_net_passed',1),('mtc_net_result',0),
        ('mtc_net_authority_result',0),('mtc_net_adapter_result',0),
        ('mtc_net_offered',1),('mtc_net_available',1),
        ('mtc_net_profile',2 if profile=='landmark' else 1),
        ('mtc_net_signer_mask',0 if profile=='landmark' else 3),
        ('mtc_net_credential_ok',1),('mtc_net_handshake_ok',1),
        ('mtc_net_native_certverify_ok',1),('mtc_net_native_finished_state_ok',1),
        ('mtc_net_group_ok',1),('mtc_net_application_ok',1),('mtc_net_close_ok',1),
        ('mtc_net_cleanup_ok',1),('mtc_net_rx_fault',0),('mtc_net_overflow_count',0),
        ('mtc_net_serial',manifest['server_serial'])):
        print(f'  {name:<38} {value}')
    if profile=='landmark':print('  mtc_net_landmark_store_result           0')
    print('  mtc_net_negotiated_group must equal mtc_net_requested_group for the chosen build.')
    if profile=='landmark-unavailable':
        print('  mtc_net_landmark_unavailable            1')
        print('  mtc_net_landmark_store_result           -999 (not imported)')
    print('  TARGET WALL TIMING (modes 9, 13 and 16), read only once mtc_net_done=1:')
    print('  mtc_net_phase_elapsed_ms[0..11], mtc_net_phase_observed_mask, mtc_net_total_elapsed_ms')
    print('  Phase 6 includes UART waits. Use debugger values if the UART report is missing.')
    print('  Host/server status alone is not a client PASS.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',choices=('standalone','landmark','landmark-unavailable'),default='standalone')
    parser.add_argument('--group',choices=tuple(GROUPS))
    parser.add_argument('--elf',type=Path,default=ROOT/'firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf',
                        help='ELF flashed manually; defaults to this repository Release build')
    parser.add_argument('--server-key',type=Path,help='override the matching key found in the pinned source snapshot')
    parser.add_argument('--openssl',default='openssl',help='local OpenSSL for public-key matching only')
    parser.add_argument('--image',help='existing image; otherwise use artifacts/image/image-id.txt')
    parser.add_argument('--server-pair-fixture',type=Path,
                        help='MT batch16/mtc/ecdsa-p256 directory with both server credentials')
    parser.add_argument('--port',help='explicit ST-LINK port')
    parser.add_argument('--baud',type=int,default=115200)
    parser.add_argument('--board-wait',type=float,default=60)
    parser.add_argument('--attempt-timeout',type=float,default=300)
    parser.add_argument('--results',type=Path)
    parser.add_argument('--verbose',action='store_true')
    parser.add_argument('--run',action='store_true',help='start one owned bridge/server attempt after preflight')
    parser.add_argument('--mode8-verified',action='store_true',
                        help='operator confirms mode 8 passed; not automated evidence')
    parser.add_argument('--mode12-verified',action='store_true',
                        help='operator confirms offline landmark adapter and regressions passed')
    args=parser.parse_args()
    if args.group is None:
        args.group='X25519MLKEM768' if args.profile=='landmark-unavailable' else 'P-256'
    if args.profile=='landmark-unavailable' and args.group!='X25519MLKEM768':
        parser.error('Landmark-unavailable comparison requires X25519MLKEM768')
    if args.profile=='landmark-unavailable' and args.server_pair_fixture is None:
        parser.error('Landmark-unavailable case requires --server-pair-fixture')
    if not (ROOT/'host/scenario_menu.py').is_file():
        parser.error('Run this launcher from its installed repository host directory')
    if not math.isfinite(args.board_wait) or args.board_wait<=0 or args.baud<=0 or \
            not math.isfinite(args.attempt_timeout) or args.attempt_timeout<=0:
        parser.error('Timeouts must be finite and positive; baud must be positive')
    if args.run and args.profile!='landmark' and not args.mode8_verified:
        parser.error('--run requires operator confirmation --mode8-verified')
    if args.run and args.profile=='landmark' and not args.mode12_verified:
        parser.error('--run with landmark requires operator confirmation --mode12-verified')
    if args.run and args.server_pair_fixture and not re.fullmatch(r'sha256:[0-9a-f]{64}',args.image or ''):
        parser.error('--run with a server pair requires --image sha256:<immutable image ID>')
    args.elf=args.elf.expanduser().resolve()
    if not args.elf.is_file():
        parser.error('ELF must exist')
    key=args.server_key.expanduser().resolve() if args.server_key is not None else None
    if args.results is not None:
        args.results=args.results.expanduser().resolve()
    from prepare_run import atomic_text
    artifacts=ROOT/'artifacts';artifacts.mkdir(exist_ok=True)
    lock=(artifacts/'scenario-menu.lock').open('a')
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close();parser.error('Close the existing scenario menu/launcher before preparing this run')
    bridge=None
    try:
        public=ROOT/('host/mtc_network_landmark' if args.profile=='landmark' else 'host/mtc_network')
        manifest=json.loads((public/'manifest.json').read_text())
        if manifest['schema']!=1:
            raise ValueError('Unsupported public manifest schema')
        if key is None:
            key=find_matching_source_key(manifest,args.openssl)
            if key is not None:
                print('Matching source-snapshot key found:',key)
            elif sys.stdin.isatty():
                entered=input('Matching local MTC server key path (or b to cancel): ').strip()
                if not entered or entered.lower()=='b':
                    raise ValueError('No server key selected')
                key=Path(entered).expanduser().resolve()
            else:
                raise ValueError('No matching source-snapshot key found; supply --server-key')
        if not key.is_file():
            raise ValueError('Matching local server key does not exist: '+str(key))
        certificate=public/'server.pem'
        pem=certificate.read_bytes()
        if hashlib.sha256(pem).hexdigest()!=manifest['server_certificate_sha256_pem']:
            raise ValueError('Public server certificate changed')
        der=ssl.PEM_cert_to_DER_cert(pem.decode('ascii'))
        if hashlib.sha256(der).hexdigest()!=manifest['server_certificate_sha256_der']:
            raise ValueError('Public server certificate DER changed')
        material=ROOT/'firmware/wolfSSL_TLS13/mtc_core/mtc_network_fixture.h'
        standalone_manifest=json.loads((ROOT/'host/mtc_network/manifest.json').read_text())
        if hashlib.sha256(material.read_bytes()).hexdigest()!=standalone_manifest['firmware_material_sha256']:
            raise ValueError('Firmware public authority material differs from its recorded header')
        if args.profile=='landmark':
            mts1=public/'trusted-subtrees.mts1'
            if hashlib.sha256(mts1.read_bytes()).hexdigest()!=manifest['mts1_sha256']:
                raise ValueError('Public landmark trust store differs from its pinned digest')
            landmark_header=ROOT/'firmware/wolfSSL_TLS13/mtc_core/mtc_network_landmark_fixture.h'
            if hashlib.sha256(landmark_header.read_bytes()).hexdigest()!=manifest['firmware_landmark_material_sha256']:
                raise ValueError('Firmware landmark material differs from its recorded header')
        pair_fixture=None
        pair_manifest=None
        if args.server_pair_fixture is not None:
            pair_fixture=args.server_pair_fixture.expanduser().resolve()
            pair_manifest=json.loads((pair_fixture/'manifest.json').read_text())
            landmark_manifest=json.loads((ROOT/'host/mtc_network_landmark/manifest.json').read_text())
            if (pair_manifest.get('profile')!='ecdsa-p256' or
                    pair_manifest.get('ca_id')!=standalone_manifest['server_credential_id'] or
                    pair_manifest.get('log_number')!=1 or pair_manifest.get('latest_landmark')!=1 or
                    pair_manifest.get('server_hostname')!=standalone_manifest['expected_dns'] or
                    landmark_manifest['server_credential_id']!=
                    pair_manifest['ca_id']+'.1.1.1' or
                    landmark_manifest['server_spki_sha256']!=standalone_manifest['server_spki_sha256']):
                raise ValueError('Pair fixture identity differs from pinned STM32 credentials')
            expected_files={
                'standalone-0000.pem':standalone_manifest['server_certificate_sha256_pem'],
                'landmark-0000.pem':landmark_manifest['server_certificate_sha256_pem'],
                'authority.bin':standalone_manifest['authority_pin_sha256'],
                'trust.bin':landmark_manifest['source_trust_bin_sha256'],
            }
            for name,expected in expected_files.items():
                if hashlib.sha256((pair_fixture/name).read_bytes()).hexdigest()!=expected:
                    raise ValueError('Pair fixture file differs from pinned STM32 material: '+name)
            for name,expected in (
                    ('mtc-ca.pem',pair_manifest['mtc_ca_certificate_sha256']),
                    ('mtc-representation-root.pem',standalone_manifest['root_pin_sha256'])):
                der=ssl.PEM_cert_to_DER_cert((pair_fixture/name).read_text())
                if hashlib.sha256(der).hexdigest()!=expected:
                    raise ValueError('Pair fixture CA certificate differs from pinned material: '+name)
            landmark_header=ROOT/'firmware/wolfSSL_TLS13/mtc_core/mtc_network_landmark_fixture.h'
            if hashlib.sha256(landmark_header.read_bytes()).hexdigest()!=landmark_manifest['firmware_landmark_material_sha256']:
                raise ValueError('Firmware landmark material differs from its recorded header')
        now=check_window(manifest)
        spki_hash,openssl_version=checked_public_key(key,args.openssl,manifest['server_spki_sha256'])
        run_id='mtc-'+args.profile+'-'+args.group+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
        session=artifacts/'mtc-network'/run_id;session.mkdir(parents=True,exist_ok=False)
        metadata_path=session/'prepared-env.json'
        command=[sys.executable,str(ROOT/'host/prepare_run.py'),'--elf',str(args.elf),
                 '--metadata',str(metadata_path)]
        if args.results is not None: command+=['--results',str(args.results)]
        prepared=subprocess.run(command,cwd=ROOT,capture_output=True,text=True,timeout=30)
        (session/'prepare.log').write_text(prepared.stdout+prepared.stderr)
        if prepared.returncode:
            raise ValueError('ELF preparation failed; inspect '+str(session/'prepare.log'))
        values=json.loads(metadata_path.read_text())['environment']
        results=Path(values['STM32_RESULTS'])
        record={'run_id':run_id,'prepared_utc':datetime.now(timezone.utc).isoformat(),
                'preflight_unix_time':now,'profile':args.profile,
                'requested_group':args.group,'negotiated_group':None,
                'firmware_elf':values['FIRMWARE_ELF'],'firmware_id':values['FIRMWARE_ID'],
                'board_flash_verified':False,'operator_mode8_confirmation':args.mode8_verified,
                'operator_mode12_confirmation':args.mode12_verified,
                'server_key_path':str(key),'server_public_key_sha256':spki_hash,
                'key_match_openssl_version':openssl_version,
                'public_manifest_sha256':hashlib.sha256((public/'manifest.json').read_bytes()).hexdigest(),
                'landmark_mts1_sha256':manifest.get('mts1_sha256'),
                'landmark_trust_scope':manifest.get('trust_scope'),
                'server_pair_fixture':str(pair_fixture) if pair_fixture else None,
                'server_pair_manifest_sha256':(hashlib.sha256((pair_fixture/'manifest.json').read_bytes()).hexdigest()
                                                if pair_fixture else None),
                'client_verdict':None,'target_compute_time_ns':None,'target_energy_j':None,
                'raw_capture_required':True,
                'network_started':False,'on_disk_source_sha256':{
                    name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest()
                    for name in ('host/mtc_network_run.py','host/scenario_menu.py','host/uart_tcp_bridge.py',
                                 'host/session_control.py','host/evidence.py','host/mtc_key_lookup.py',
                                 'host/pcap_layout.py','host/x509_fixture_manager.py',
                                 'firmware/wolfSSL_TLS13/mtc_core/mtc_network_client.c',
                                 'firmware/wolfSSL_TLS13/mtc_core/mtc_tls_port.c',
                                 'firmware/wolfSSL_TLS13/mtc_core/mtc_network_landmark_fixture.c',
                                 'firmware/wolfSSL_TLS13/mtc_core/mtc_network_native.c')}}
        record_path=session/'network-host.json'
        atomic_text(record_path,json.dumps(record,indent=2)+'\n')
        print('Prepared ELF:',values['FIRMWARE_ELF'])
        print('Firmware ID:',values['FIRMWARE_ID'])
        mode=13 if args.profile=='landmark' else 16 if args.profile=='landmark-unavailable' else 9
        function=('mtc_network_landmark_fixture_run' if args.profile=='landmark' else
                  'mtc_network_landmark_unavailable_fixture_run' if args.profile=='landmark-unavailable' else
                  'mtc_network_fixture_run')
        print('Required firmware mode: LAB_RUN_TLS13',mode)
        print('Required manual build call: '+function+'(&hlpuart1, '+GROUPS[args.group]+');')
        if pair_fixture:
            print('Server pair prepared: Landmark then Standalone; client profile remains',args.profile)
        print('This hashes a file; it does not verify flashed bytes or the compiled group.')
        if not args.run:
            print('PREPARED ONLY - no Docker or serial process started.')
            flag='--mode12-verified' if args.profile=='landmark' else '--mode8-verified'
            print('After prerequisite target acceptance, repeat with --run '+flag+'.')
            print('Record:',record_path)
            return 0
        image=args.image or values.get('IMAGE_ID')
        if not image: raise ValueError('Provide --image or prepare a saved image ID first')
        image_id=require_local_image(image)
        try:
            from serial.tools import list_ports
        except ImportError:
            raise ValueError('Activate the existing Python environment with pyserial; no installation attempted') from None
        from scenario_menu import Bridge,wait_for_board,execute_attempt
        bridge=Bridge(session,args)
        print('Close any separately launched bridge or serial monitor first.')
        port=wait_for_board(args,list_ports)
        if port is None or not bridge.start(port):
            raise ValueError('Bridge was not ready; no Docker server was started')
        check_window(manifest)
        attempt_id=run_id+'-a0001'
        name='stm32-mtc-'+uuid.uuid4().hex[:12]
        server=['docker','run','--rm','--init','--stop-timeout','5','--name',name,
                '-p','127.0.0.1:4443:4443','-e','LAB_IMAGE_ID='+image_id,
                '-v',str(public)+':/fixtures/'+('mtc-network-landmark' if args.profile=='landmark' else 'mtc-network')+':ro',
                '-v',str(key)+':/fixtures/keys/server-key.pem:ro',
                '-v',str(results)+':/results',image_id,
                '--case','mtc-landmark' if args.profile=='landmark' else 'mtc-standalone','--group',args.group,'--scenario','valid',
                '--run-id',attempt_id,'--firmware-id',values['FIRMWARE_ID'],
                '--repetitions','1','--attempt-timeout',str(args.attempt_timeout),
                '--mtc-cert',('mtc-network-landmark' if args.profile=='landmark' else 'mtc-network')+'/server.pem','--mtc-key','keys/server-key.pem',
                '--mtc-id',manifest['server_credential_id']]
        if pair_fixture:
            server[server.index(image_id):server.index(image_id)]=[
                '-v',str(pair_fixture)+':/fixtures/mtc-pair:ro']
            server[server.index('--mtc-cert')+1]='mtc-pair/standalone-0000.pem'
            server[server.index('--mtc-id')+1]=standalone_manifest['server_credential_id']
            server+=['--mtc-standalone-trust','mtc-pair/authority.bin',
                     '--mtc-landmark-id',landmark_manifest['server_credential_id'],
                     '--mtc-landmark-trust','mtc-pair/trust.bin',
                     '--mtc-landmark-cert','mtc-pair/landmark-0000.pem',
                     '--mtc-landmark-key','keys/server-key.pem',
                     '--mtc-ca','mtc-pair/mtc-ca.pem',
                     '--mtc-ca-root','mtc-pair/mtc-representation-root.pem']
        record.update(image_id=image_id,network_started=True,server_command=server,
                      semantics='one server attempt; STM32 verdict requires a matching UART report')
        atomic_text(record_path,json.dumps(record,indent=2)+'\n')
        try:
            attempt, _ = execute_attempt(
                server, name, attempt_id, 1, args, session, bridge, results,
                scenario=network_scenario(args.profile, args.group))
            record['attempt']=attempt
        finally:
            record['finished_utc']=datetime.now(timezone.utc).isoformat()
            saved=session/(attempt_id+'-host.json')
            if saved.is_file() and 'attempt' not in record:
                record['attempt']=json.loads(saved.read_text())
            if 'attempt' in record:
                record['client_verdict']=record['attempt'].get('client_verdict')
            atomic_text(record_path,json.dumps(record,indent=2)+'\n')
        print('\n'+'='*72)
        print('  RUN RESULT - correlate server, UART and PCAP evidence')
        print('='*72)
        print('  Host outcome:',record['attempt']['outcome'])
        print('  Server exit code:',record['attempt']['server_exit_code'])
        verdict=record['attempt'].get('client_verdict')
        print('  STM32 UART verdict:', ('SELF-REPORTED PASS' if verdict['passed'] else 'SELF-REPORTED FAIL')
              if verdict else 'MISSING - inspect saved UART evidence')
        if verdict:
            print('  STM32 check mask:', verdict.get('check_mask'))
            print('  STM32 signer mask:', verdict.get('mtc_signer_mask'))
            print('  STM32 trace complete:', record['attempt'].get('target_trace_complete'))
        else:
            print_client_checks(manifest,args.profile)
        print('  Server results:',record['attempt']['server_results'])
        print('  Bridge/host evidence:',session)
        print('Record:',record_path)
        return 0 if record['attempt']['outcome']=='server_completed' else 1
    finally:
        try:
            if bridge is not None: bridge.stop()
        finally:
            lock.close()


if __name__=='__main__':
    def interrupt(signum,frame): raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupt)
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt,EOFError):
        print('\nStopped owned network attempt. Inspect saved host evidence; no client PASS inferred.')
        raise SystemExit(130)
    except (OSError,ValueError,KeyError,subprocess.TimeoutExpired) as exc:
        print('ERROR:',exc,file=sys.stderr)
        raise SystemExit(1)
