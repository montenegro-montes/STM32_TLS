"""Analyze one completed 48-campaign matrix from its pinned saved captures."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import uuid

from campaign_analysis import ATTEMPT, analyze_campaign_folder
from campaign_matrix import campaign_plan
from generate_energy_images import level_for
from pcap_layout import campaign_label, campaign_name

ROOT = Path(__file__).resolve().parents[1]
MATRIX_ROOT = ROOT / 'artifacts' / 'matrix'


def read_checkpoint(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Matrix checkpoint is missing or is a symbolic link: ' + str(path))
    state = json.loads(path.read_text())
    slots = state.get('slots') or []
    expected = campaign_plan(full_and_special=True)
    if (state.get('schema') != 1 or state.get('status') != 'complete' or
            (state.get('context') or {}).get('matrix_selection') != 'full-and-special' or
            len(slots) != len(expected) or
            any(slot.get('status') != 'complete' or
                {key: slot.get(key) for key in ('signature', 'scenario', 'case')} != plan
                for slot, plan in zip(slots, expected))):
        raise ValueError('Expected a completed 48-campaign full-and-special checkpoint: ' + str(path))
    ids = [slot.get('campaign_id') for slot in slots]
    if (any(not isinstance(identity, str) or not re.fullmatch(r'[0-9a-f]{16}', identity)
            for identity in ids) or len(set(ids)) != len(ids)):
        raise ValueError('Matrix campaign IDs are missing, invalid or duplicated')
    return state


def select_checkpoint(request):
    if request != 'latest':
        path = Path(request).expanduser().absolute()
        return path, read_checkpoint(path)
    candidates = []
    for path in MATRIX_ROOT.glob('matrix-*.json'):
        try:
            state = read_checkpoint(path)
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            continue
        candidates.append((state.get('created_utc', ''), path.name, path, state))
    if not candidates:
        raise ValueError('No completed 48-campaign full-and-special checkpoint; pass --matrix CHECKPOINT')
    _, _, path, state = max(candidates)
    return path, state


def preflight(state):
    """Resolve every input before creating any report; never scan unrelated campaigns."""
    selected = []
    expected_attempts = (state['context']['warmups'] + state['context']['handshakes'])
    for slot in state['slots']:
        identity = slot['campaign_id']
        name = campaign_name(identity, campaign_label(slot['case'], 'X25519MLKEM768', slot['signature']))
        pcap_dir = ROOT / 'artifacts' / 'pcap' / name
        report = ROOT / 'artifacts' / 'measurement' / name / 'campaign.json'
        if pcap_dir.is_symlink() or report.is_symlink() or not pcap_dir.is_dir() or not report.is_file():
            raise ValueError('Missing saved campaign input: ' + name)
        if hashlib.sha256(report.read_bytes()).hexdigest() != slot.get('report_sha256'):
            raise ValueError('Campaign report differs from matrix checkpoint: ' + name)
        pcaps = [p for p in pcap_dir.glob('*.pcap') if ATTEMPT.fullmatch(p.stem)]
        if len(pcaps) != expected_attempts or any(
                ATTEMPT.fullmatch(p.stem).group(1) != identity for p in pcaps):
            raise ValueError(f'{name}: expected {expected_attempts} saved PCAP attempts')
        selected.append((slot, pcap_dir, level_for(slot['signature'])))
    return selected


def analyze_matrix(request, analyze_one, fixtures=None, output_dir=None):
    checkpoint, state = select_checkpoint(request)
    selected = preflight(state)
    if output_dir is None:
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        output_dir = ROOT / 'artifacts' / 'analysis' / (checkpoint.stem + '-' + stamp + '-' + uuid.uuid4().hex[:8])
    output_dir = Path(output_dir).expanduser().absolute()
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError('Choose a new output directory to preserve analysis evidence: ' + str(output_dir))
    output_dir.mkdir(parents=True)
    failures = 0
    print(f'Analyzing {len(selected)} campaigns from {checkpoint}', flush=True)
    for index, (slot, pcap_dir, level) in enumerate(selected, 1):
        print(f"[{index}/{len(selected)}] {level} / {slot['signature']} / {slot['case']}", flush=True)
        base = output_dir / level / f"campaign-{slot['campaign_id']}.csv"
        failures += bool(analyze_campaign_folder(pcap_dir, base, analyze_one, fixtures))
    print(f'Analysis saved under {output_dir}; {failures} campaigns contain attempts without TLS PASS', flush=True)
    return 1 if failures else 0
