"""Explicit, pinned empirical clock adjustment; never claims electrical calibration."""
import hashlib
import json
import math
from pathlib import Path


def load_adjustment(path, rate):
    source=Path(path).expanduser().resolve();raw=source.read_bytes()
    data=json.loads(raw);fit=data['fit'];capture=data['capture']
    if (data.get('schema')!=1 or data.get('kind')!='cpu-load-sync-calibration' or
            data.get('status')!='PROVISIONAL' or fit.get('status')!='PROVISIONAL' or
            fit.get('mapping')!='sample_time_s = offset_s + scale * mcu_elapsed_s'):
        raise ValueError('Unsupported synchronization experiment or mapping')
    offset,scale=fit['offset_s'],fit['scale']
    residual=fit['max_residual_s']
    if (any(type(v) not in (int,float) or not math.isfinite(v) for v in (offset,scale,residual)) or
            abs(offset)>0.02 or abs(scale-1)>0.005 or not 0<=residual<=0.003 or
            fit.get('matched_edges')!=11):
        raise ValueError('Synchronization coefficients exceed provisional acceptance limits')
    if (data.get('sample_rate_hz')!=rate or capture.get('sample_rate_hz')!=rate or
            capture.get('trigger_mode')!='hardware' or capture.get('complete') is not True or
            capture.get('end_received') is not True or capture.get('missing_samples')!=0 or capture.get('error')):
        raise ValueError('Synchronization experiment rate/trigger/completeness mismatch')
    clock=data.get('clock_reference',{}).get('lse_msi_enabled')
    if type(clock) is not bool:raise ValueError('Synchronization experiment lacks clock-reference identity')
    sample=source.parent/'power/current.csv'
    sample_hash=hashlib.sha256(sample.read_bytes()).hexdigest()
    if (sample_hash!=data.get('sample_sha256') or
            sample_hash!=capture['files']['current.csv']['sha256']):
        raise ValueError('Synchronization source sample hash mismatch')
    return dict(status='PROVISIONAL',source_path=str(source),source_sha256=hashlib.sha256(raw).hexdigest(),
        archived_source='sync-calibration.json',sample_sha256=sample_hash,
        sample_rate_hz=rate,offset_s=offset,scale=scale,max_residual_s=residual,
        drift_ppm=(scale-1)*1e6,core_clock_hz=data['pattern']['core_clock_hz'],
        lse_msi_enabled=clock,meter_identity=capture['identity'],meter_firmware=capture['firmware'],
        voltage_reference_v=capture['voltage_reference_v'],
        electrically_validated=False,
        limitation='Empirical load-response fit; not absolute timing calibration. Same board/clock/wiring required; board identity is operator-assumed.'),raw


def validate_capture(adjustment, power, referenced):
    capture=power.get('capture',{})
    anchor=capture.get('campaign_anchor',{})
    if (power.get('mode')!='automatic' or capture.get('trigger_mode')!='hardware' or
            capture.get('sample_rate_hz')!=adjustment['sample_rate_hz'] or
            capture.get('voltage_reference_v')!=adjustment['voltage_reference_v'] or
            anchor.get('core_clock_hz')!=adjustment['core_clock_hz'] or
            referenced!=adjustment['lse_msi_enabled'] or
            capture.get('identity')!=adjustment['meter_identity'] or
            capture.get('firmware')!=adjustment['meter_firmware']):
        raise ValueError('Requested sync adjustment does not match this capture/meter/clock; no campaign started')
