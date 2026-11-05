"""Bounded CPU-load synchronization experiment; fits are provisional, not electrical calibration."""
import csv
import hashlib
import json
import math
from pathlib import Path
import statistics
import time

from prepare_run import atomic_text
from scenario_menu import wait_for_board
from stlink_v3pwr import STLinkCapture


def fit_current(path, pattern, rate):
    if rate not in (1000,2000,5000,10000,20000):raise ValueError('Unsupported ASCII sample rate')
    hz=pattern['core_clock_hz'];edges=pattern['edges']
    if not hz or len(edges)!=12 or [e['level'] for e in edges]!=[1,0]*6:
        raise ValueError('Invalid calibration edge pattern')
    origin=edges[0];times=[]
    for edge in edges:
        seconds=((edge['target_cycle32']-origin['target_cycle32']) & 0xffffffff)/hz
        ticks=((edge['target_tick_ms']-origin['target_tick_ms']) & 0xffffffff)/1000
        if abs(seconds-ticks)>0.002:raise ValueError('DWT/tick disagreement')
        times.append(seconds)
    if any(not 0.95 < b-a < 1.05 for a,b in zip(times,times[1:])):
        raise ValueError('Calibration edge intervals differ from the one-second pattern')
    # Bin to approximately 1 ms; retain the actual sample-center time.
    width=max(1,rate//1000);bins=[];values=[];start=0
    with Path(path).open(newline='') as source:
        for index,row in enumerate(csv.DictReader(source)):
            current=float(row['current_a'])
            if (int(row['record_id'])!=index or not math.isfinite(current) or current<0 or
                    abs(float(row['time_s'])-index/rate)>1e-8):
                raise ValueError('Calibration requires consecutive finite current samples; repeat after stabilization')
            if not values:start=index
            values.append(current)
            if len(values)==width:
                bins.append(((start+index)/(2*rate),statistics.mean(values)));values=[]
    pairs=[];contrasts=[]
    for edge,expected in zip(edges[1:],times[1:]):
        before=[i for t,i in bins if expected-0.3<t<expected-0.15]
        after=[i for t,i in bins if expected+0.15<t<expected+0.3]
        if len(before)<20 or len(after)<20:raise ValueError('Insufficient calibration sample coverage')
        left,right=statistics.median(before),statistics.median(after)
        contrast=abs(right-left);noise=max(statistics.pstdev(before),statistics.pstdev(after),1e-6)
        if contrast<max(5*noise,0.00005) or (right>left)!=bool(edge['level']):
            raise ValueError('CPU load is not distinguishable from noise; an external switched load is required')
        threshold=(left+right)/2;candidates=[]
        for (t0,i0),(t1,i1) in zip(bins,bins[1:]):
            if not expected-0.15<t0<t1<expected+0.15:continue
            if ((i0<threshold<=i1) if edge['level'] else (i0>threshold>=i1)):
                candidates.append(t0+(threshold-i0)*(t1-t0)/(i1-i0))
        if not candidates:raise ValueError('No matching current transition')
        if max(candidates)-min(candidates)>0.005:raise ValueError('Ambiguous current transition; repeat calibration')
        pairs.append((expected,statistics.median(candidates)));contrasts.append(contrast)
    xbar=statistics.mean(x for x,y in pairs);ybar=statistics.mean(y for x,y in pairs)
    scale=sum((x-xbar)*(y-ybar) for x,y in pairs)/sum((x-xbar)**2 for x,y in pairs)
    offset=ybar-scale*xbar;residuals=[y-offset-scale*x for x,y in pairs]
    maximum=max(abs(r) for r in residuals)
    if maximum>0.003 or abs(scale-1)>0.005:
        raise ValueError('Clock fit exceeds provisional residual/drift limits')
    return dict(status='PROVISIONAL',electrically_validated=False,applied_to_campaigns=False,
        method='CPU arithmetic/NOP current transitions, approximately 1 ms bins, linear least squares',
        mapping='sample_time_s = offset_s + scale * mcu_elapsed_s',offset_s=offset,scale=scale,
        drift_ppm=(scale-1)*1e6,max_residual_s=maximum,
        rms_residual_s=math.sqrt(statistics.mean(r*r for r in residuals)),
        minimum_current_contrast_a=min(contrasts),matched_edges=len(pairs),
        pairs=[dict(mcu_s=x,current_s=y) for x,y in pairs],
        limitation='Includes load-response and threshold bias; residuals are not absolute timing accuracy. Independent electrical validation required.')


def run_calibration(args, directory, bridge, list_ports, confirm_power_on):
    capture=None;report=dict(schema=1,kind='cpu-load-sync-calibration',status='starting',sample_rate_hz=args.meter_rate)
    try:
        port=wait_for_board(args,list_ports)
        if not port or not bridge.start(port):raise ValueError('Board UART unavailable')
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            state=bridge.snapshot()
            if state.get('runtime_ready_id'):break
            time.sleep(0.05)
        else:raise ValueError('No firmware READY')
        if not state.get('runtime_capabilities',0)&0x1000:
            raise ValueError('Build and flash firmware with calibration support first')
        referenced=bool(state.get('runtime_capabilities',0)&0x2000)
        report['clock_reference']=dict(lse_msi_enabled=referenced,
            source='READY register readback',accuracy_verified=False)
        print('  MCU clock: '+('LSE-referenced MSI enabled; nominal CPU 80 MHz' if referenced else
              'No LSE/MSI reference confirmed; unreferenced or older firmware'))
        capture=STLinkCapture(directory/'power',args.meter_port,args.meter_rate,trigger_mode='hardware',
                            settle_seconds=0 if getattr(args,'meter_thermal_ready',False) else getattr(args,'meter_settle_seconds',180),
                            reference_temperature=getattr(args,'meter_reference_c',None),
                            cooldown_seconds=getattr(args,'meter_cooldown_max_seconds',600))
        capture.prepare(confirm_power_on=confirm_power_on);capture.start()
        args.meter_thermal_ready=True
        args.meter_reference_c=capture.reference_temperature
        if capture.first.is_set():raise ValueError('Samples arrived before the requested calibration edge')
        identity=directory.name;nonce=state['runtime_ready_id'];deadline=time.monotonic()+20
        bridge.runtime_control.issue_probe(identity,nonce,deadline,calibration=True)
        print('  Calibration: 12 one-second arithmetic/NOP intervals at %d Hz. No TLS or debugger.' % args.meter_rate)
        while time.monotonic()<deadline:
            capture.check();state=bridge.snapshot()
            if state.get('runtime_ready_id')!=nonce:raise ValueError('Board reset during calibration')
            ack=state.get('runtime_probe_ack') or {}
            if ack.get('attempt_id')==identity and ack.get('calibration'):
                report['pattern']=ack['calibration'];break
            time.sleep(0.05)
        else:raise ValueError('Calibration ACK timeout; check PF13/TGI and flashed firmware')
        metadata=capture.stop();report['capture']=metadata
        if not metadata.get('complete'):raise ValueError('Calibration capture incomplete or contains gaps; repeat after stabilization')
        report['fit']=fit_current(directory/'power/current.csv',report['pattern'],args.meter_rate)
        report['sample_sha256']=hashlib.sha256((directory/'power/current.csv').read_bytes()).hexdigest()
        report['status']='PROVISIONAL'
        print('  Provisional offset (ms): %.3f; drift (ppm): %.2f; maximum residual (ms): %.3f' % (
            report['fit']['offset_s']*1000,report['fit']['drift_ppm'],report['fit']['max_residual_s']*1000))
        print('  Saved only; no correction applied to TLS campaigns. Repeat at least three times.')
    except (OSError,ValueError,RuntimeError) as exc:
        report.update(status='UNAVAILABLE',error=str(exc));print('  Calibration unavailable: '+str(exc))
    finally:
        if capture is not None:report['capture']=capture.stop()
        bridge.stop()
        atomic_text(directory/'calibration.json',json.dumps(report,indent=2)+'\n')
        print('  Calibration evidence: '+str(directory/'calibration.json'))
    return 0 if report['status']=='PROVISIONAL' else 1
