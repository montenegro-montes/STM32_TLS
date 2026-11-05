"""Bounded best-effort shutdown of an explicitly identified, runner-owned meter."""
from datetime import datetime, timezone
from pathlib import Path
import uuid

from stlink_v3pwr import STLinkCapture


def power_off_meter(root, port, expected_identity=None):
    """Call only after acquisition/reader/bridge cleanup; never scan unknown ports."""
    if not port:
        print('  Shutdown: no known owned meter port; VOUT OFF cannot be confirmed.',flush=True)
        return False
    parent=Path(root)/'artifacts/power-control'
    if parent.parent.is_symlink() or parent.is_symlink():
        print('  Shutdown: unsafe power-control log path; VOUT OFF not confirmed.',flush=True)
        return False
    control=None
    confirmed=False
    try:
        parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        name='interrupt-off-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
        control=STLinkCapture(parent/name,port)
        info=control.prepare(require_power=False)
        if expected_identity is not None and info.get('identity')!=expected_identity:
            raise ValueError('Meter identity differs; refusing to switch another instrument')
        control.power_off_vout()
        confirmed=control.info.get('vout_state_after_power_off')=='off'
        print('  Shutdown: VOUT OFF confirmed. AUX and voltage settings unchanged.',flush=True)
    except (OSError,ValueError,RuntimeError) as exc:
        print('  Shutdown: VOUT OFF NOT CONFIRMED: '+str(exc),flush=True)
    finally:
        if control is not None and control.directory.is_dir():
            try:
                control.stop()
                print('  Shutdown log: '+str(control.directory/'capture.json'),flush=True)
            except Exception as exc:
                print('  Shutdown log finalization failed: '+str(exc),flush=True)
    return confirmed


def close_measurement(args, root):
    """Retry idempotent closes of owned resources, then turn off only VOUT."""
    if args is None:
        return False
    capture=getattr(args,'campaign_capture_controller',None)
    meter=getattr(args,'runtime_power_capture',None)
    identity=None
    for candidate in (getattr(capture,'capture',None),getattr(capture,'probe',None),meter):
        if candidate is not None:
            identity=candidate.info.get('identity') or identity
    for resource in (capture,meter,getattr(args,'campaign_container',None),
                     getattr(args,'_shutdown_bridge',None)):
        if resource is not None:
            try:
                resource.stop()
            except Exception as exc:
                print('  Shutdown resource cleanup failed: '+str(exc),flush=True)
    if getattr(args,'functional_only',False) or getattr(args,'meter_backend',None)!='stlink-v3pwr':
        print('  Shutdown: no runner-controlled meter in this mode.',flush=True)
        return True
    return power_off_meter(root,getattr(args,'meter_port',None),identity)
