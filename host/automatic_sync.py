"""Discover a compatible empirical fit or collect one before the TLS menu."""
from datetime import datetime, timezone
import time
import uuid

from scenario_menu import wait_for_board
from stlink_v3pwr import STLinkCapture
from sync_adjustment import load_adjustment, validate_capture
from sync_calibration import run_calibration


def latest_compatible(root, rate, power, referenced):
    # Generated directory names begin with UTC timestamps. Ignore filesystem
    # mtime: copying an older experiment must not make it the newest one.
    candidates=sorted(root.glob('sync-*/calibration.json'),key=lambda p:p.parent.name,reverse=True)
    for source in candidates:
        try:
            adjustment,_=load_adjustment(source,rate)
            validate_capture(adjustment,power,referenced)
            return source
        except (OSError,ValueError,KeyError,TypeError):
            continue
    return None


def automatic_sync_setup(args, artifacts, bridge_factory, list_ports, power_on, confirm_power_on):
    if (getattr(args,'sync_calibration',None) is not None or args.no_auto_sync or
            args.legacy_reset or args.functional_only or args.meter_backend!='stlink-v3pwr' or not args.meter_port):
        return
    print('  Automatic synchronization: looking for the latest compatible provisional calibration.')
    bridge=capture=None
    try:
        if not power_on(args,artifacts):
            print('  Automatic synchronization skipped: target power not confirmed.');return
        stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
        preflight=artifacts/'calibration'/('check-'+stamp)
        preflight.mkdir(mode=0o700,parents=True,exist_ok=False)
        bridge=bridge_factory(preflight,args)
        port=wait_for_board(args,list_ports)
        if not port or not bridge.start(port):raise ValueError('Board UART unavailable')
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            state=bridge.snapshot()
            if state.get('runtime_ready_id'):break
            time.sleep(0.05)
        else:raise ValueError('Firmware READY unavailable')
        referenced=bool(state.get('runtime_capabilities',0)&0x2000)
        capture=STLinkCapture(preflight/'meter',args.meter_port,args.meter_rate)
        capture.prepare(confirm_power_on=confirm_power_on)
        # This project fixes the nominal CPU clock at 80 MHz. The actual
        # campaign anchor is checked again before TLS; this is only discovery.
        power=dict(mode='automatic',capture=dict(capture.info,trigger_mode='hardware',
                   campaign_anchor=dict(core_clock_hz=80000000)))
        source=latest_compatible(artifacts/'calibration',args.meter_rate,power,referenced)
        capture.stop();capture=None
        bridge.stop();bridge=None
        if source is None:
            print('  No compatible calibration found; collecting a new provisional fit before TLS.')
            directory=artifacts/'calibration'/('sync-'+stamp)
            directory.mkdir(mode=0o700,parents=True,exist_ok=False)
            if run_calibration(args,directory,bridge_factory(directory,args),list_ports,confirm_power_on):
                raise ValueError('New calibration was not usable')
            source=directory/'calibration.json'
            adjustment,_=load_adjustment(source,args.meter_rate)
            validate_capture(adjustment,power,referenced)
        args.sync_calibration=source
        args.sync_calibration_auto=True
        print('  Selected synchronization experiment: '+str(source))
        print('  TLS campaigns will retain both raw and empirically adjusted estimates.')
    except (OSError,ValueError,RuntimeError,KeyError,TypeError) as exc:
        args.sync_calibration=None
        print('  Automatic synchronization unavailable: '+str(exc))
        print('  Continuing to the TLS menu without correction; original timing/current evidence is retained.')
    finally:
        if capture is not None:capture.stop()
        if bridge is not None:bridge.stop()
