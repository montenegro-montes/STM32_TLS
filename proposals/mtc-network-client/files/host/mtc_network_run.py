#!/usr/bin/env python3
"""Candidate manual standalone run: prepare by default, network only with --run.

Not installed in the active host workflow. No build, flash or install operation.
Server exit status never establishes an STM32 PASS. No energy/timing acquisition.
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
import shutil
import signal
import subprocess
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
GROUPS={'P-256':'MTC_NETWORK_P256', 'SecP256r1MLKEM768':'MTC_NETWORK_HYBRID'}


def check_window(manifest):
    now=int(time.time())
    if not manifest['valid_from']<=now<=manifest['valid_until']:
        raise ValueError('Public fixture is outside its real UTC validity intersection; no historical clock fallback')
    return now


def image_identity(image):
    if shutil.which('docker') is None:
        raise ValueError('Docker CLI is required for --run; no installation attempted')
    result=subprocess.run(['docker','image','inspect','--format','{{.Id}}',image],
                          capture_output=True,text=True,timeout=30)
    identity=result.stdout.strip()
    if result.returncode or not re.fullmatch(r'sha256:[0-9a-f]{64}',identity):
        raise ValueError('Cannot resolve the existing Docker image to an immutable ID')
    return identity


def checked_public_key(key_path, openssl, expected):
    executable=shutil.which(openssl)
    if executable is None:
        raise ValueError('Requested OpenSSL executable is unavailable; no installation attempted')
    # The only output captured from the key is its public SPKI. Never log key bytes.
    result=subprocess.run([executable,'pkey','-in',str(key_path),'-passin','pass:',
                           '-pubout','-outform','DER'],stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
    if result.returncode or not result.stdout or len(result.stdout)>8192:
        raise ValueError('Cannot export public key; supply the matching unencrypted laboratory key')
    public_hash=hashlib.sha256(result.stdout).hexdigest()
    if public_hash!=expected:
        raise ValueError('Server key does not match the public standalone certificate')
    version=subprocess.run([executable,'version'],capture_output=True,text=True,timeout=10)
    if version.returncode:
        raise ValueError('Cannot record OpenSSL version')
    return public_hash,version.stdout.strip()


def print_client_checks(manifest):
    print('\nCLIENT CHECKS - expected values, never assignments')
    for name,value in (
        ('mtc_net_done',1),('mtc_net_passed',1),('mtc_net_result',0),
        ('mtc_net_authority_result',0),('mtc_net_adapter_result',0),
        ('mtc_net_offered',1),('mtc_net_available',1),('mtc_net_signer_mask',3),
        ('mtc_net_credential_ok',1),('mtc_net_handshake_ok',1),
        ('mtc_net_native_certverify_ok',1),('mtc_net_native_finished_state_ok',1),
        ('mtc_net_group_ok',1),('mtc_net_application_ok',1),('mtc_net_close_ok',1),
        ('mtc_net_cleanup_ok',1),('mtc_net_rx_fault',0),('mtc_net_overflow_count',0),
        ('mtc_net_serial',manifest['server_serial'])):
        print(f'  {name:<38} {value}')
    print('  mtc_net_negotiated_group must equal mtc_net_requested_group for the chosen build.')
    print('  Host/server status alone is not a client PASS.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--group',choices=tuple(GROUPS),required=True)
    parser.add_argument('--elf',type=Path,required=True,help='exact ELF built and flashed manually')
    parser.add_argument('--server-key',type=Path,required=True,help='matching local laboratory key; never copied')
    parser.add_argument('--openssl',default='openssl',help='local OpenSSL for public-key matching only')
    parser.add_argument('--image',help='existing image; otherwise use artifacts/image/image-id.txt')
    parser.add_argument('--port',help='explicit ST-LINK port')
    parser.add_argument('--baud',type=int,default=115200)
    parser.add_argument('--board-wait',type=float,default=60)
    parser.add_argument('--attempt-timeout',type=float,default=300)
    parser.add_argument('--results',type=Path)
    parser.add_argument('--verbose',action='store_true')
    parser.add_argument('--run',action='store_true',help='start one owned bridge/server attempt after preflight')
    parser.add_argument('--mode8-verified',action='store_true',
                        help='operator confirms mode 8 and classical/hybrid regressions passed; not automated evidence')
    args=parser.parse_args()
    if not (ROOT/'host/scenario_menu.py').is_file():
        parser.error('Candidate is not installed in the repository host directory; keep pending tests intact')
    if not math.isfinite(args.board_wait) or args.board_wait<=0 or args.baud<=0 or \
            not math.isfinite(args.attempt_timeout) or args.attempt_timeout<=0:
        parser.error('Timeouts must be finite and positive; baud must be positive')
    if args.run and not args.mode8_verified:
        parser.error('--run requires operator confirmation --mode8-verified after adapter and regression checks')
    args.elf=args.elf.expanduser().resolve(); key=args.server_key.expanduser().resolve()
    if not args.elf.is_file() or not key.is_file():
        parser.error('ELF and matching local server key must exist')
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
        public=ROOT/'host/mtc_network'
        manifest=json.loads((public/'manifest.json').read_text())
        if manifest['schema']!=1:
            raise ValueError('Unsupported public manifest schema')
        certificate=public/'server.pem'
        if hashlib.sha256(certificate.read_bytes()).hexdigest()!=manifest['server_certificate_sha256_pem']:
            raise ValueError('Public server certificate changed')
        material=ROOT/'firmware/wolfSSL_TLS13/mtc_core/mtc_network_fixture.h'
        if hashlib.sha256(material.read_bytes()).hexdigest()!=manifest['firmware_material_sha256']:
            raise ValueError('Firmware public material differs from its recorded header')
        now=check_window(manifest)
        spki_hash,openssl_version=checked_public_key(key,args.openssl,manifest['server_spki_sha256'])
        run_id='mtc-network-'+args.group+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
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
                'preflight_unix_time':now,'requested_group':args.group,'negotiated_group':None,
                'firmware_elf':values['FIRMWARE_ELF'],'firmware_id':values['FIRMWARE_ID'],
                'board_flash_verified':False,'operator_mode8_confirmation':args.mode8_verified,
                'server_key_path':str(key),'server_public_key_sha256':spki_hash,
                'key_match_openssl_version':openssl_version,
                'public_manifest_sha256':hashlib.sha256((public/'manifest.json').read_bytes()).hexdigest(),
                'client_verdict':None,'target_compute_time_ns':None,'target_energy_j':None,
                'network_started':False,'on_disk_source_sha256':{
                    name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest()
                    for name in ('host/mtc_network_run.py','host/scenario_menu.py','host/uart_tcp_bridge.py',
                                 'host/session_control.py','firmware/wolfSSL_TLS13/mtc_core/mtc_network_client.c',
                                 'firmware/wolfSSL_TLS13/mtc_core/mtc_network_native.c')}}
        record_path=session/'network-host.json'
        atomic_text(record_path,json.dumps(record,indent=2)+'\n')
        print('Prepared ELF:',values['FIRMWARE_ELF'])
        print('Firmware ID:',values['FIRMWARE_ID'])
        print('Required manual build call: mtc_network_fixture_run(&hlpuart1, '+GROUPS[args.group]+');')
        print('This hashes a file; it does not verify flashed bytes or the compiled group.')
        if not args.run:
            print('PREPARED ONLY - no Docker or serial process started.')
            print('After prerequisite target acceptance, repeat with --run --mode8-verified.')
            print('Record:',record_path)
            return 0
        image=args.image or values.get('IMAGE_ID')
        if not image: raise ValueError('Provide --image or prepare a saved image ID first')
        image_id=image_identity(image)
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
                '-v',str(public)+':/fixtures/mtc-network:ro',
                '-v',str(key)+':/fixtures/keys/server-key.pem:ro',
                '-v',str(results)+':/results',image_id,
                '--case','mtc-standalone','--group',args.group,'--scenario','valid',
                '--run-id',attempt_id,'--firmware-id',values['FIRMWARE_ID'],
                '--repetitions','1','--attempt-timeout',str(args.attempt_timeout),
                '--mtc-cert','mtc-network/server.pem','--mtc-key','keys/server-key.pem',
                '--mtc-id',manifest['server_credential_id']]
        record.update(image_id=image_id,network_started=True,server_command=server,
                      semantics='one server attempt; STM32 verdict requires manual debugger evidence')
        atomic_text(record_path,json.dumps(record,indent=2)+'\n')
        try:
            attempt,_=execute_attempt(server,name,attempt_id,1,args,session,bridge,results)
            record['attempt']=attempt
        finally:
            record['finished_utc']=datetime.now(timezone.utc).isoformat()
            saved=session/(attempt_id+'-host.json')
            if saved.is_file() and 'attempt' not in record:
                record['attempt']=json.loads(saved.read_text())
            atomic_text(record_path,json.dumps(record,indent=2)+'\n')
        print_client_checks(manifest)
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
