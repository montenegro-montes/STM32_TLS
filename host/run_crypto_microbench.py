#!/usr/bin/env python3
"""Capture separate STM32 wolfCrypt primitive bursts with STLINK-V3PWR.

Requires the dedicated LAB_RUN_TLS13=15 ELF already flashed, PF13->TGI,
common ground and VOUT supply. This runner does not build or flash firmware.
"""
import argparse
import csv
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import time

from phase_energy import integrate_phase_windows
from stlink_v3pwr import STLinkCapture
from stlink_ports import (v3pwr_candidates, macos_stlink_ports,
                          discover_power_roles, identify_ports)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ELF = ROOT/'artifacts/crypto-isolated/firmware-build-01/Release/wolfSSL_TLS13.elf'
OPERATION_COUNT = 23  # Legacy firmware-build-01.
SHAKE_OPERATION_IDS = (23, 24, 25)
SHAKE_OPERATION_COUNT = SHAKE_OPERATION_IDS[-1] + 1
SHAKE_ELF_MARKER = b"512B-to-32B"
ECC_CHECK_OPERATION_IDS = (26, 27, 28)
ECC_IMPORT_CHECK_OPERATION_IDS = (29, 30, 31)
ECC_OPERATION_IDS = ECC_CHECK_OPERATION_IDS + ECC_IMPORT_CHECK_OPERATION_IDS
ECC_OPERATION_COUNT = ECC_OPERATION_IDS[-1] + 1
ECC_ELF_MARKER = b"ec_public_key_import_check"
CSV_FIELDS = ('run_id','firmware_sha256','primitive','variant','batch_id','phase',
              'calls','energy_j','duration_s','status','sample_rate_hz',
              'voltage_reference_v','alignment','capture_directory')


def elapsed(point, origin, hz):
    tick, cycle = point
    ticks = (tick-origin[0]) & 0xffffffff
    cycles = (cycle-origin[1]) & 0xffffffff
    expected = Decimal(ticks)*hz/1000
    wraps = int(((expected-Decimal(cycles))/(1<<32)).to_integral_value())
    if wraps < 0 or ticks > 24*60*60*1000:
        raise ValueError('Invalid MCU clock wrap')
    seconds = (Decimal(cycles)+wraps*(1<<32))/hz
    if abs(seconds-Decimal(ticks)/1000)>Decimal('.002'):
        raise ValueError('DWT cycles disagree with HAL ticks')
    return seconds


def parse_lines(lines, expected_id):
    anchor = None
    windows = []
    done = False
    for line in lines:
        parts = line.strip().split(',')
        if parts[0] == 'A' and len(parts)==5:
            if anchor is not None or int(parts[4])!=expected_id:
                raise ValueError('Unexpected anchor')
            anchor=((int(parts[1]),int(parts[2])),int(parts[3]))
        elif parts[0] == 'W' and len(parts)==12:
            if int(parts[1])!=expected_id or parts[5] not in ('idle','active'):
                raise ValueError('Unexpected batch identity')
            windows.append(dict(primitive=parts[2],variant=parts[3],batch=int(parts[4]),
                                phase=parts[5],calls=int(parts[6]),
                                start=(int(parts[7]),int(parts[8])),
                                end=(int(parts[9]),int(parts[10])),result=int(parts[11])))
        elif line=='DONE':
            done=True
        elif line.startswith(('ERROR','FAIL')):
            raise ValueError('Firmware benchmark failed: '+line)
    if not done or anchor is None or len(windows)!=20:
        raise ValueError('Incomplete benchmark report')
    if sorted((w['batch'],w['phase']) for w in windows) != [
            (batch,phase) for batch in range(10) for phase in ('active','idle')]:
        raise ValueError('Missing or duplicate batch window')
    if len({(w['primitive'],w['variant']) for w in windows})!=1:
        raise ValueError('Mixed primitive or variant')
    if any(w['result'] or (w['phase']=='active' and w['calls']<=0) or
           (w['phase']=='idle' and w['calls']!=0) for w in windows):
        raise ValueError('Failed or invalid primitive call count')
    return anchor, windows


def integrate(rows, anchor, metadata, current_csv, run_id, firmware_hash, directory):
    if not metadata.get('complete') or metadata.get('trigger_mode')!='hardware' or metadata.get('missing_samples'):
        raise ValueError('Incomplete hardware-triggered current capture')
    origin,hz=anchor
    if hz<=0:
        raise ValueError('Invalid MCU clock')
    rate=metadata['sample_rate_hz']
    scale=Decimal(1)/rate
    capture_end=Decimal(metadata['samples']-1)/rate
    windows={}
    for row in rows:
        key=(row['batch'],row['phase'])
        start=elapsed(row['start'],origin,hz)
        end=elapsed(row['end'],origin,hz)
        if start<0 or end<=start or end>capture_end or end-start<2*scale:
            raise ValueError(f'Unresolved interval {key}: {start}..{end}')
        windows[key]=(start,end)
    integrated=integrate_phase_windows(current_csv,windows,rate,metadata['voltage_reference_v'])
    if any(v['status']!='ESTIMATED' for v in integrated.values()):
        raise ValueError('Current samples do not cover every interval')
    output=[]
    for row in rows:
        window=integrated[(row['batch'],row['phase'])]
        output.append(dict(run_id=run_id,firmware_sha256=firmware_hash,
                           primitive=row['primitive'],variant=row['variant'],
                           batch_id=row['batch'],phase=row['phase'],calls=row['calls'],
                           energy_j=window['energy_j'],duration_s=window['duration_s'],
                           status='PROVISIONAL',sample_rate_hz=rate,
                           voltage_reference_v=metadata['voltage_reference_v'],
                           alignment='GPIO-first-sample-provisional',
                           capture_directory=str(directory)))
    return output


def read_until(serial, expected, timeout, transcript):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        raw=serial.readline()
        if not raw:
            continue
        line=raw.decode('ascii',errors='replace').strip()
        transcript.append(line)
        if line.startswith('ERROR') or line=='FAIL':
            raise ValueError('Board reported '+line)
        if line.startswith(expected):
            return line
    raise TimeoutError('Board did not send '+expected)


def ready_operation_count(line):
    parts=line.split(',')
    if parts==['READY','crypto-bench-v1']:
        return OPERATION_COUNT
    if len(parts)==3 and parts[:2]==['READY','crypto-bench-v1']:
        count=int(parts[2])
        if count in (OPERATION_COUNT,SHAKE_OPERATION_COUNT,ECC_OPERATION_COUNT):
            return count
    raise ValueError('Invalid benchmark READY operation count: '+line)


def probe_ready(serial, transcript, attempts=3, timeout_per_attempt=5):
    """Probe the flashed UART protocol after the board supply is available."""
    for _ in range(attempts):
        serial.write(b'PING\n')
        try:
            return read_until(serial,'READY,crypto-bench-v1',timeout_per_attempt,transcript)
        except TimeoutError:
            continue
    raise TimeoutError('No crypto-bench READY from the STM32 UART. The --elf path '
                       'selects a local file; it does not flash or verify the board. '
                       'Check mode-15 flash, board supply/V3PWR VOUT, and UART port.')


def run_one(serial, args, op_id, run_dir, firmware_hash, previous_capture=None):
    operation_dir=run_dir/f'op-{op_id:02d}'
    operation_dir.mkdir(parents=True,exist_ok=False)
    transcript=[]
    capture=None
    metadata=None
    go_sent=False
    try:
        capture=STLinkCapture(operation_dir/'power',args.meter_port,args.rate,
                              trigger_mode='hardware',settle_seconds=args.settle_seconds,
                              conditioning_reuse=previous_capture)
        capture.prepare(confirm_power_on=(lambda voltage: args.allow_power_on))
        # V3PWR may be the board's only supply. Probe after VOUT is checked/enabled.
        serial.reset_input_buffer()
        ready=probe_ready(serial,transcript)
        if ready_operation_count(ready)!=getattr(args,'operation_count',OPERATION_COUNT):
            raise ValueError('Flashed benchmark operation count does not match the selected ELF')
        capture.start()
        serial.write(f'GO {op_id}\n'.encode('ascii'))
        go_sent=True
        read_until(serial,'START',args.timeout,transcript)
        read_until(serial,'DONE',args.timeout,transcript)
        if not capture.first.wait(5):
            raise ValueError('No current samples after PF13/TGI edge')
        capture.check()
    except Exception as exc:
        (operation_dir/'failure.json').write_text(json.dumps(dict(
            error_type=type(exc).__name__,error=str(exc),meter_started=bool(capture and capture.start_requested),
            go_sent=go_sent),indent=2)+'\n')
        raise
    finally:
        if capture is not None:
            metadata=capture.stop()
        if go_sent:
            serial.write(b'STOP\n')
        (operation_dir/'uart.log').write_text('\n'.join(transcript)+'\n')
    anchor,rows=parse_lines(transcript,op_id)
    records=integrate(rows,anchor,metadata,operation_dir/'power/current.csv',
                      args.run_id,firmware_hash,operation_dir)
    (operation_dir/'batch_windows.json').write_text(json.dumps(dict(anchor=anchor,rows=rows),indent=2)+'\n')
    return records


def resolve_ports(board, meter, available, metadata, discover=discover_power_roles):
    """Reuse the campaign's USB-role logic; never guess between ambiguous devices."""
    devices={port.device for port in available}
    if board and board not in devices:
        raise ValueError('STM32 UART is disconnected: '+board)
    if meter and meter not in devices:
        raise ValueError('V3PWR PWR port is disconnected: '+meter)
    if (not board or not meter) and v3pwr_candidates(available) and not any(
            metadata.get(port.device, {}).get('interface')==4
            for port in v3pwr_candidates(available)):
        metadata,_=discover(available,metadata,board)
    board,meter=identify_ports(available,metadata,board,meter)
    if not board or not meter:
        raise ValueError('Could not identify one STM32 UART and one V3PWR PWR port. '
                         'Close other serial users or pass --uart-port and --meter-port.')
    if Path(board).resolve()==Path(meter).resolve():
        raise ValueError('STM32 UART and V3PWR PWR must be different ports')
    return board,meter


def resolve_probe_uart(board, available, metadata, discover=discover_power_roles):
    devices={port.device for port in available}
    if board and board not in devices:
        raise ValueError('STM32 UART is disconnected: '+board)
    chosen,_=identify_ports(available,metadata,board,None)
    if not chosen and v3pwr_candidates(available):
        metadata,_=discover(available,metadata,board)
        chosen,_=identify_ports(available,metadata,board,None)
    if not chosen:
        raise ValueError('Could not identify one STM32 UART; pass --uart-port.')
    return chosen


def validate_elf(path):
    if not path.is_file() or path.read_bytes()[:4]!=b'\x7fELF':
        raise ValueError('Benchmark ELF is missing or invalid: '+str(path)+
                         '. Build mode 15 with host/build_firmware.py or pass --elf.')
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    manifest=path.parent.parent/'build.json'
    if manifest.is_file():
        info=json.loads(manifest.read_text())
        if info.get('lab_mode')!=15 or info.get('returncode')!=0 or info.get('elf_sha256')!=digest:
            raise ValueError('ELF does not match a successful mode-15 build.json')
    return digest


def operation_count_from_elf(path):
    # The SHAKE variant string is present in the ELF when IDs 23–25 exist.
    # Old build manifests did not record the operation count.
    contents=path.read_bytes()
    if ECC_ELF_MARKER in contents:
        return ECC_OPERATION_COUNT
    if SHAKE_ELF_MARKER in contents:
        return SHAKE_OPERATION_COUNT
    return OPERATION_COUNT


def open_board_uart(serial_module, device):
    connection=serial_module.Serial(port=None,baudrate=115200,timeout=.2,write_timeout=2)
    connection.dtr=False
    connection.rts=False
    connection.port=device
    connection.open()
    return connection


def previous_capture(run_dir, op_id):
    if op_id<=0:
        return None
    path=run_dir/f'op-{op_id-1:02d}'/'power/capture.json'
    return json.loads(path.read_text()) if path.is_file() else None


def resume_run(run_dir, run_id, firmware_hash, operation_count=OPERATION_COUNT):
    """Preserve completed batches and archive only a closed, incomplete attempt."""
    manifest=json.loads((run_dir/'run.json').read_text())
    if (manifest.get('run_id')!=run_id or manifest.get('elf_sha256')!=firmware_hash or
            manifest.get('mode')!=15 or
            manifest.get('operation_count',OPERATION_COUNT)!=operation_count):
        raise ValueError('Resume run metadata does not match the selected benchmark ELF')
    batches=run_dir/'batches.csv'
    with batches.open(newline='') as source:
        reader=csv.DictReader(source)
        if tuple(reader.fieldnames or ())!=CSV_FIELDS:
            raise ValueError('Resume batches.csv schema differs from this runner')
        rows=list(reader)
    if len(rows)%20 or len(rows)>20*operation_count:
        raise ValueError('Resume batches.csv has an incomplete operation')
    completed=len(rows)//20
    for op_id in range(completed):
        directory=run_dir/f'op-{op_id:02d}'
        capture=json.loads((directory/'power/capture.json').read_text())
        report=directory/'batch_windows.json'
        subset=rows[20*op_id:20*(op_id+1)]
        if (not capture.get('complete') or not report.is_file() or
                any(row['run_id']!=run_id or row['firmware_sha256']!=firmware_hash or
                    row['status']!='PROVISIONAL' for row in subset) or
                len({(row['primitive'],row['variant']) for row in subset})!=1):
            raise ValueError(f'Completed operation {op_id} has inconsistent saved evidence')
    remaining=[path for path in run_dir.glob('op-*') if path.is_dir() and
               path.name not in {f'op-{i:02d}' for i in range(completed)}]
    if remaining:
        expected=run_dir/f'op-{completed:02d}'
        if len(remaining)!=1 or remaining[0]!=expected or completed>=operation_count:
            raise ValueError('Unexpected operation directories; inspect before resuming')
        capture=expected/'power/capture.json'
        if not capture.is_file():
            raise ValueError('Current operation has no closed capture.json; stop the original runner first')
        archive=run_dir/'interrupted'
        archive.mkdir(exist_ok=True)
        target=archive/(expected.name+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
        expected.rename(target)
        print('Preserved incomplete operation at '+str(target),flush=True)
    return completed,rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--uart-port',help='STM32 UART; autodetected when omitted')
    parser.add_argument('--meter-port',help='V3PWR PWR interface; autodetected when omitted')
    parser.add_argument('--elf',type=Path,default=DEFAULT_ELF,
                        help='Exact mode-15 ELF flashed to the board; defaults to firmware-build-01')
    choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--operation-id',type=int)
    choice.add_argument('--all',action='store_true')
    choice.add_argument('--shake-only',action='store_true',
                        help='Capture SHAKE256 with 512-byte input and 16/24/32-byte output; requires SHAKE mode-15 ELF')
    choice.add_argument('--ecc-key-check-only',action='store_true',
                        help='Capture wc_ecc_check_key for P-256/P-384/P-521; requires ECC-check ELF')
    choice.add_argument('--ecc-import-check-only',action='store_true',
                        help='Capture EC public-key import plus wc_ecc_check_key for P-256/P-384/P-521')
    choice.add_argument('--probe-only',action='store_true',
                        help='Check benchmark UART READY without starting V3PWR capture')
    parser.add_argument('--output-root',type=Path,default=Path('artifacts/crypto-isolated'))
    parser.add_argument('--run-id',default=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    parser.add_argument('--rate',type=int,default=20000)
    parser.add_argument('--timeout',type=float,default=600)
    parser.add_argument('--settle-seconds',type=float,default=180)
    parser.add_argument('--resume',action='store_true',
                        help='Resume an interrupted --all run using its saved completed batches')
    parser.add_argument('--allow-power-on',action='store_true',
                        help='Operator authorizes V3PWR VOUT activation when it is OFF')
    args=parser.parse_args()
    if args.resume and not args.all:
        parser.error('--resume requires --all')
    if args.operation_id is not None and not 0<=args.operation_id<ECC_OPERATION_COUNT:
        parser.error(f'Operation ID must be 0..{ECC_OPERATION_COUNT-1}')
    try:
        from serial.tools import list_ports
        available=list(list_ports.comports())
        metadata,_=macos_stlink_ports()
        if args.probe_only:
            args.uart_port=resolve_probe_uart(args.uart_port,available,metadata)
        else:
            firmware_hash=validate_elf(args.elf)
            args.operation_count=operation_count_from_elf(args.elf)
            if (args.shake_only or args.operation_id in SHAKE_OPERATION_IDS) and args.operation_count<SHAKE_OPERATION_COUNT:
                raise ValueError('Selected ELF has no SHAKE operations; build and select the SHAKE mode-15 ELF')
            if ((args.ecc_key_check_only or args.ecc_import_check_only or
                 args.operation_id in ECC_OPERATION_IDS) and args.operation_count<ECC_OPERATION_COUNT):
                raise ValueError('Selected ELF has no EC key-check operations; build and select the new mode-15 ELF')
            args.uart_port,args.meter_port=resolve_ports(
                args.uart_port,args.meter_port,available,metadata)
    except (OSError,ValueError,ImportError) as exc:
        parser.error(str(exc))
    import serial
    if args.probe_only:
        print(f'STM32 UART: {args.uart_port}',flush=True)
        with open_board_uart(serial,args.uart_port) as connection:
            transcript=[]
            try:
                ready=probe_ready(connection,transcript)
            except TimeoutError as exc:
                parser.exit(2,f'Benchmark firmware probe failed: {exc}\n')
            print(f'Benchmark UART READY received ({ready_operation_count(ready)} operations)')
        return
    print(f'STM32 UART: {args.uart_port}\nV3PWR PWR: {args.meter_port}\nELF: {args.elf}',flush=True)
    run_dir=args.output_root/args.run_id
    if args.resume:
        try:
            start_id,all_rows=resume_run(run_dir,args.run_id,firmware_hash,args.operation_count)
        except (OSError,ValueError,KeyError,TypeError) as exc:
            parser.error('Cannot resume safely: '+str(exc))
        print(f'Resuming after {start_id} complete operations',flush=True)
    else:
        run_dir.mkdir(parents=True,exist_ok=False)
        (run_dir/'run.json').write_text(json.dumps(dict(run_id=args.run_id,
             operator_selected_elf=str(args.elf.resolve()),elf_sha256=firmware_hash,
             mode=15,operation_count=args.operation_count,flashed_elf_identity_verified=False,
             synchronization='provisional GPIO first-sample assumption'),indent=2)+'\n')
        start_id=0
        all_rows=[]
    if start_id==args.operation_count:
        print('All benchmark operations are already complete')
        return
    with open_board_uart(serial,args.uart_port) as connection:
        operations=(range(start_id,args.operation_count) if args.all else
                    SHAKE_OPERATION_IDS if args.shake_only else
                    ECC_CHECK_OPERATION_IDS if args.ecc_key_check_only else
                    ECC_IMPORT_CHECK_OPERATION_IDS if args.ecc_import_check_only else
                    (args.operation_id,))
        for op_id in operations:
            print(f'Capturing operation {op_id}/{args.operation_count-1}',flush=True)
            try:
                rows=run_one(connection,args,op_id,run_dir,firmware_hash,
                             previous_capture(run_dir,op_id))
            except TimeoutError as exc:
                parser.exit(2,f'Benchmark UART timeout: {exc}\n'
                              f'UART evidence: {run_dir/f"op-{op_id:02d}"/"uart.log"}\n')
            all_rows.extend(rows)
            with (run_dir/'batches.csv').open('w',newline='') as stream:
                writer=csv.DictWriter(stream,fieldnames=CSV_FIELDS)
                writer.writeheader();writer.writerows(all_rows)
    print('Saved provisional capture '+str(run_dir/'batches.csv'))


if __name__=='__main__':
    main()
