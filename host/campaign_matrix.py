"""Restartable orchestration of the existing stm32-measure campaigns."""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import uuid

from docker_preflight import require_local_image
from pcap_layout import campaign_label, campaign_name
from prepare_run import atomic_text
from signature_profiles import CAMPAIGN_PROFILES

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ((11, 'x509'), (12, 'mtc-standalone'), (13, 'mtc-landmark'))
SPECIAL_SCENARIOS = ((17, 'mtc-landmark-expired'),
                     (18, 'mtc-landmark-corrupted'),
                     (15, 'mtc-reconnect'), (16, 'mtc-coverage-reconnect'))


def campaign_plan(mldsa_special_only=False, full_and_special=False):
    if mldsa_special_only and full_and_special:
        raise ValueError('Choose one matrix selection')
    baseline = [dict(signature=p.name, scenario=n, case=case)
                for p in CAMPAIGN_PROFILES for n, case in SCENARIOS]
    special = [dict(signature=p.name, scenario=n, case=case)
               for p in CAMPAIGN_PROFILES if p.name.startswith('ML-DSA-')
               for n, case in SPECIAL_SCENARIOS]
    return special if mldsa_special_only else baseline + special if full_and_special else baseline


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def read_json(path):
    if path.is_symlink():
        raise ValueError('Refusing symlink: '+str(path))
    return json.loads(path.read_text())


def save(path, state):
    state['updated_utc'] = timestamp()
    atomic_text(path, json.dumps(state, indent=2)+'\n')


def snapshot(args, image, forwarded):
    """Pin files, not a claim about flashed bytes or physical instrument accuracy."""
    if not args.elf.is_file():
        raise ValueError('Select the ELF actually flashed using --elf')
    elf_bytes = args.elf.read_bytes()
    if elf_bytes[:4] != b'\x7fELF':
        raise ValueError('Select the ELF actually flashed using --elf')
    bundle = args.signature_fixtures
    if bundle is None:
        pointer = ROOT/'artifacts/signature-provisioning.json'
        bundle = Path(read_json(pointer)['bundle']) if pointer.is_file() else ROOT/'artifacts/signature-fixtures'
    bundle = bundle.expanduser().resolve()
    if not (bundle/'manifest.json').is_file():
        raise ValueError('Prepare all credentials first: ./bin/stm32-measure --prepare-signatures all')
    header = ROOT/'firmware/wolfSSL_TLS13/mtc_core/signature_fixture_profiles.h'
    manifest = read_json(bundle/'manifest.json')
    if digest(header) != manifest.get('public_header_sha256'):
        raise ValueError('Credential/public-header mismatch; prepare, rebuild and flash before starting a matrix')
    pins = {}
    # Hash private inputs without copying their contents into the checkpoint.
    for directory in (bundle, ROOT/'artifacts/x509-chains'):
        if directory.is_symlink():
            raise ValueError('Refusing symlink input directory: '+str(directory))
        if directory.is_dir():
            for path in sorted(directory.rglob('*')):
                if path.is_symlink():
                    raise ValueError('Refusing symlink credential input: '+str(path))
                if path.is_file():
                    pins[str(path)] = digest(path)
    path_options = {'--sync-calibration', '--fixtures', '--standalone-key', '--landmark-key'}
    for index, value in enumerate(forwarded):
        flag, separator, supplied = value.partition('=')
        if flag not in path_options:
            continue
        if not separator:
            if index+1 == len(forwarded):
                raise ValueError('Missing path for '+flag)
            supplied=forwarded[index+1]
        selected=Path(supplied).expanduser().resolve()
        if selected.is_dir():
            for path in sorted(selected.rglob('*')):
                if path.is_file():
                    pins[str(path)]=digest(path)
        elif selected.is_file():
            pins[str(selected)]=digest(selected)
        else:
            raise ValueError('Missing pinned input: '+str(selected))
    sources = {}
    for directory in (ROOT/'host', ROOT/'firmware/wolfSSL_TLS13'):
        for path in sorted(directory.rglob('*')):
            if path.suffix in ('.py', '.c', '.h', '.ld') and path.is_file():
                sources[str(path.relative_to(ROOT))] = digest(path)
    for relative in ('src/internal.c', 'src/tls13.c', 'wolfcrypt/src/asn.c',
                     'wolfcrypt/src/ecc.c', 'wolfcrypt/src/wc_mldsa.c',
                     'wolfcrypt/src/wc_mlkem.c', 'wolfcrypt/src/wc_slhdsa.c',
                     'wolfssl/version.h'):
        path=ROOT/'third_party/wolfssl'/relative
        sources[str(path.relative_to(ROOT))]=digest(path)
    sources['bin/stm32-measure'] = digest(ROOT/'bin/stm32-measure')
    sources['bin/stm32-campaign-matrix'] = digest(ROOT/'bin/stm32-campaign-matrix')
    plan = campaign_plan(args.mldsa_special_only,args.full_and_special)
    if args.mldsa_special_only or args.full_and_special:
        expected = 'all-with-ml-dsa-a2' if args.full_and_special else 'two-leaf-a2'
        if manifest.get('fixture_variant') != expected:
            raise ValueError('Special cases require the matching two-leaf A2 credential bundle')
        for selection in ('ML-DSA-44','ML-DSA-65','ML-DSA-87'):
            item=read_json(bundle/('profile-%02d'%next(p.id for p in CAMPAIGN_PROFILES if p.name==selection))/'manifest.json')
            if (item.get('fixture_variant') != 'two-leaf-a2' or
                    item.get('source_checkpoint_tree_size') != 2 or
                    not item.get('a2_landmark_certificate_sha256')):
                raise ValueError('Special cases require a complete two-leaf fixture for '+selection)
    if args.full_and_special:
        expected_profiles={'profile-%02d'%p.id for p in CAMPAIGN_PROFILES}
        if set(manifest.get('profiles',())) != expected_profiles:
            raise ValueError('Full plus special matrix requires all twelve signature profiles')
        for profile in CAMPAIGN_PROFILES:
            folder=bundle/('profile-%02d'%profile.id)
            item=read_json(folder/'manifest.json')
            if item.get('signature_profile') != profile.name:
                raise ValueError('Fixture profile identity mismatch: '+profile.name)
            for name in ('root.der','ca.der','authority.mca2','trusted-subtrees.mts1'):
                if (folder/name).read_bytes() not in elf_bytes:
                    raise ValueError('Selected ELF lacks '+profile.name+' public material: '+name)
            if profile.name.startswith('ML-DSA-') and bytes.fromhex(item['a2_landmark_certificate_sha256']) not in elf_bytes:
                raise ValueError('Selected ELF lacks '+profile.name+' A2 certificate pin')
    context = dict(elf=str(args.elf), firmware_sha256=digest(args.elf), image_id=image,
                signature_bundle=str(bundle), public_header_sha256=digest(header),
                input_sha256=pins, source_sha256=sources, forwarded_options=forwarded,
                warmups=args.warmups, handshakes=args.handshakes,
                signatures=list(dict.fromkeys(slot['signature'] for slot in plan)),
                scenarios=[list(item) for item in dict.fromkeys(
                    (slot['scenario'], slot['case']) for slot in plan)])
    if args.mldsa_special_only:context['matrix_selection']='mldsa-special'
    if args.full_and_special:context['matrix_selection']='full-and-special'
    return context


def comparable_context(context):
    """Runner/journal maintenance does not change the measured implementation."""
    context = json.loads(json.dumps(context))
    context['source_sha256'] = {name: value for name, value in context['source_sha256'].items()
        if name not in ('host/campaign_matrix.py', 'bin/stm32-campaign-matrix') and
        not (name.startswith('host/') and Path(name).name.startswith('test_'))}
    return context


def compatible_existing(slot, context, *, allow_incomplete_current=False):
    """Accept historical complete output only with independently pinned evidence."""
    if context['forwarded_options'] or not completed(slot, context, require_current=not allow_incomplete_current):
        return False
    _, directory, pcap_directory = slot_paths(slot)
    report = read_json(directory/'campaign.json')
    if not (directory/'firmware.elf').is_file() or digest(directory/'firmware.elf') != context['firmware_sha256']:
        return False
    if report['campaign'].get('timeout_ms') != 30000 or report['campaign'].get('marker') is not True:
        return False
    if slot['case'] == 'x509' and (report.get('x509_depth') != 3 or report.get('x509_omit_intermediate')):
        return False
    capture = (report.get('power') or {}).get('capture') or {}
    if (capture.get('sample_rate_hz') != 20000 or
            (report.get('power') or {}).get('mode') != 'automatic'):
        return False
    recorded_sources = report.get('source_sha256') or {}
    if not recorded_sources or any(context['source_sha256'].get(name) != value
                                   for name,value in recorded_sources.items()):
        return False
    for row in report['results']:
        attempt = row.get('attempt_id', '')
        if not re.fullmatch(re.escape(directory.name)+r'-(?:warmup|measured)-[0-9]{4}', attempt):
            return False
        host_path = directory/(attempt+'-host.json')
        if not host_path.is_file():
            return False
        host = read_json(host_path)
        preparation = host.get('signature_preparation') or {}
        if preparation.get('image_id') != context['image_id']:
            return False
        bundle = Path(preparation.get('signature_bundle', ''))
        if bundle.parent != Path(context['signature_bundle']):
            return False
        manifest = str(bundle/'manifest.json')
        if context['input_sha256'].get(manifest) != preparation.get('signature_manifest_sha256'):
            return False
        depth = preparation.get('x509_fixture_folder')
        if depth and context['input_sha256'].get(str(Path(depth)/'verification_certs/manifest.json')) != preparation.get('x509_fixture_manifest_sha256'):
            return False
        command = host.get('command', [])
        if '--group' not in command or command[command.index('--group')+1] != 'X25519MLKEM768':
            return False
        pcap = host.get('pcap') or {}
        saved_pcap = pcap_directory/(attempt+'.pcap')
        if (pcap.get('complete') is not True or (pcap.get('byte_audit') or {}).get('status') != 'matched' or
                not saved_pcap.is_file() or digest(saved_pcap) != pcap.get('sha256') or
                not (pcap_directory/(attempt+'.keylog')).is_file()):
            return False
    return True


def recover_existing(state_path, state):
    """Offer compatible legacy campaigns even when no old matrix journal exists."""
    if state.get('existing_campaigns_version') == 4:
        return
    root = ROOT/'artifacts/measurement'
    candidates = []
    for index,slot in enumerate(state['slots']):
        if slot['status'] == 'complete':
            continue
        found = []
        if root.is_dir():
            for directory in root.iterdir():
                if directory.is_symlink() or not directory.is_dir() or not (directory/'campaign.json').is_file():
                    continue
                match = re.fullmatch(r'campaign-([0-9a-f]{16})-'+re.escape(campaign_label(slot['case'], 'X25519MLKEM768',slot['signature'])),directory.name)
                if not match:
                    continue
                candidate=dict(slot,campaign_id=match[1])
                try:
                    if compatible_existing(candidate,state['context']):
                        found.append(candidate)
                    elif compatible_existing(candidate,state['context'],allow_incomplete_current=True):
                        power=read_json(directory/'campaign.json').get('power') or {}
                        if power.get('status') in ('partial','incomplete'):
                            pending=state.setdefault('pending_power_cleanup',[])
                            if not any(item['campaign_id']==candidate['campaign_id'] for item in pending):
                                pending.append(candidate)
                except (OSError,ValueError,KeyError,TypeError,IndexError):
                    continue
        if len(found) == 1:
            candidates.append((index,found[0]))
        elif len(found)>1:
            print('Multiple compatible historical campaigns; not choosing automatically: '+slot['signature']+' / '+slot['case'])
    if candidates:
        print('Compatible completed campaigns found before this checkpoint:',flush=True)
        for index,slot in candidates:
            _, directory, _ = slot_paths(slot)
            power = read_json(directory/'campaign.json').get('power') or {}
            print(f"  {index+1}. {slot['signature']} / {slot['case']} / {slot['campaign_id']} / current capture: {power.get('status', 'unavailable')}",flush=True)
        if input('Type IMPORT to preserve and skip these campaigns; Enter leaves the checkpoint unchanged: ').strip() != 'IMPORT':
            raise ValueError('Historical recovery cancelled; no campaign output was changed')
        for index,slot in candidates:
            previous_slot = state['slots'][index]
            if previous_slot.get('campaign_id') and previous_slot['campaign_id'] != slot['campaign_id']:
                state.setdefault('superseded_partials', []).append(dict(previous_slot,
                    preserved_utc=timestamp(), reason='Compatible complete campaign imported; partial output retained'))
                print('  Preserving superseded partial output: '+previous_slot['campaign_id'],flush=True)
            _,directory,_=slot_paths(slot)
            slot.update(status='complete',report_sha256=digest(directory/'campaign.json'),
                        recovered_from_existing=True)
            state['slots'][index]=slot
    state['existing_campaigns_checked']=True
    state['existing_campaigns_version']=4
    save(state_path,state)


def slot_paths(slot):
    name = campaign_name(slot['campaign_id'], campaign_label(slot['case'], 'X25519MLKEM768', slot['signature']))
    return name, ROOT/'artifacts/measurement'/name, ROOT/'artifacts/pcap'/name


def complete_current(report):
    """TLS completion alone cannot qualify a measurement campaign for reuse."""
    power=report.get('power') or {}
    capture=power.get('capture') or {}
    return (power.get('mode') == 'automatic' and power.get('status') == 'complete' and
            not power.get('error') and capture.get('complete') is True and
            capture.get('acquisition_started') is True and
            capture.get('end_received') is True and capture.get('summary_received') is True and
            type(capture.get('missing_samples')) is int and capture['missing_samples'] == 0 and
            type(capture.get('samples')) is int and capture['samples'] >= 2 and not capture.get('error'))


def complete_without_meter(report):
    """A board-only campaign must explicitly report that current was not requested."""
    power = report.get('power') or {}
    return (power.get('mode') == 'manual' and power.get('status') == 'not_requested' and
            not power.get('capture') and not power.get('error'))


def complete_for_context(report, context):
    if '--no-meter' in context.get('forwarded_options', ()):
        return complete_without_meter(report)
    return complete_current(report)


def completed(slot, context, *, require_current=True):
    _, directory, _ = slot_paths(slot)
    path = directory/'campaign.json'
    if not path.is_file():
        return False
    report = read_json(path)
    rows = report.get('results', [])
    campaign = report.get('campaign', {})
    if ((require_current and not complete_for_context(report, context)) or report.get('status') != 'complete' or campaign.get('campaign_id') != slot['campaign_id'] or
            report.get('firmware_sha256') != context['firmware_sha256'] or
            report.get('signature_profile') != slot['signature'] or
            campaign.get('choice') != slot['scenario'] or
            campaign.get('warmups') != context['warmups'] or campaign.get('handshakes') != context['handshakes'] or
            len(rows) != context['warmups']+context['handshakes']):
        return False
    if {row.get('index') for row in rows} != set(range(len(rows))):
        return False
    return all(row.get('scenario_passed') is True and row.get('handshake_success') is True for row in rows)


def erase_partial(slot, state_path, state):
    """Remove only this journal-owned slot, never fixtures/calibration/other runs."""
    name, measurement, pcap = slot_paths(slot)
    artifacts = ROOT/'artifacts'
    targets = [p for p in (measurement, pcap) if p.exists() or p.is_symlink()]
    results = artifacts/'results'
    if results.is_dir():
        targets += [p for p in results.iterdir()
                    if re.fullmatch(re.escape(name)+r'-(?:warmup|measured)-[0-9]{4}', p.name)]
    for path in targets:
        if path.parent.is_symlink() or path.is_symlink() or path.resolve().parent != path.parent.resolve():
            raise ValueError('Unsafe partial-campaign path: '+str(path))
    if not targets:
        return
    print('Incomplete campaign output to remove (complete measurements are kept):', flush=True)
    for path in targets:
        print('  '+str(path.relative_to(ROOT)), flush=True)
    if input('Type RESUME to delete this incomplete campaign and restart it; Enter cancels: ').strip() != 'RESUME':
        raise ValueError('Resume cancelled; no campaign output was removed')
    state.setdefault('discarded_attempts', []).append(dict(campaign_id=slot['campaign_id'],
        signature=slot['signature'], scenario=slot['scenario'], cleanup_requested_utc=timestamp(),
        paths=[str(p.relative_to(ROOT)) for p in targets]))
    save(state_path, state)  # Audit intent before any deletion; replay remains scoped to this slot.
    lock_path = artifacts/'scenario-menu.lock'
    if lock_path.is_symlink():
        raise ValueError('Unsafe menu lock')
    with lock_path.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for path in targets:
            if path.is_symlink():
                raise ValueError('Partial campaign path changed; cleanup stopped')
            if path.is_dir():
                shutil.rmtree(path)
            elif path.exists():
                path.unlink()


def cleanup_incomplete_current(state_path, state):
    """Delete only verified partial/incomplete campaigns after the existing preview."""
    pending=state.setdefault('pending_power_cleanup',[])
    deleted={item['campaign_id'] for item in state.get('removed_incomplete_power',[])}
    # Recover jobs requeued by the earlier preserve-only policy too.
    for item in state.get('excluded_incomplete_power',[]):
        if item['campaign_id'] not in deleted and not any(p['campaign_id']==item['campaign_id'] for p in pending):
            pending.append(dict(item))
    save(state_path,state)
    for slot in list(pending):
        _,directory,_=slot_paths(slot)
        report_path=directory/'campaign.json'
        if report_path.is_file():
            power=read_json(report_path).get('power') or {}
            if power.get('status') not in ('partial','incomplete'):
                raise ValueError('Refusing cleanup: campaign no longer reports incomplete current')
            if not compatible_existing(slot,state['context'],allow_incomplete_current=True):
                raise ValueError('Incomplete campaign identity/evidence changed; nothing removed')
        # A previous interruption during deletion may have removed campaign.json.
        # Continue only for an already confirmed cleanup intent in this journal.
        elif not any(item['campaign_id']==slot['campaign_id'] for item in state.get('discarded_attempts',[])):
            raise ValueError('Missing incomplete campaign report; cleanup refused')
        erase_partial(slot,state_path,state)
        state.setdefault('removed_incomplete_power',[]).append(dict(campaign_id=slot['campaign_id'],removed_utc=timestamp()))
        pending.remove(slot)
        save(state_path,state)


def run_child(command):
    """Forward Ctrl+C once and allow the existing runner to close owned resources."""
    child = subprocess.Popen(command, start_new_session=True)
    try:
        return child.wait(), False
    except KeyboardInterrupt:
        global _shutdown_requested
        _shutdown_requested=True
        print('\nPausing matrix; waiting for campaign/bridge/container cleanup...', flush=True)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            os.killpg(child.pid, signal.SIGINT)
            deadline = time.monotonic()+180
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    child.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
                raise RuntimeError('Forced shutdown: verify orphan processes/containers before resuming')
            return 130, True
        finally:
            signal.signal(signal.SIGINT, signal.SIG_IGN)


def prune_empty_checkpoints(folder):
    """Remove only journals with no associated saved campaign output."""
    referenced=set()
    for parent in (ROOT/'artifacts/measurement',ROOT/'artifacts/pcap',ROOT/'artifacts/results'):
        if parent.is_symlink():
            raise ValueError('Unsafe artifact directory; empty-checkpoint cleanup refused')
        if parent.is_dir():
            for path in parent.iterdir():
                match=re.match(r'^campaign-([0-9a-f]{16})(?:-|$)',path.name)
                if match:
                    referenced.add(match[1])
    def identities(value):
        found=set()
        if isinstance(value,dict):
            if 'campaign_id' in value and value['campaign_id'] is not None:
                identity=value['campaign_id']
                if not isinstance(identity,str) or not re.fullmatch(r'[0-9a-f]{16}',identity):
                    raise ValueError('Invalid campaign ID in checkpoint; retaining it')
                found.add(identity)
            for child in value.values():
                found.update(identities(child))
        elif isinstance(value,list):
            for child in value:found.update(identities(child))
        return found
    for path in sorted(folder.glob('matrix-*.json')):
        if path.is_symlink():
            continue
        try:
            before=digest(path)
            saved=read_json(path)
            if saved.get('schema')!=1 or not isinstance(saved.get('slots'),list):
                continue
            if identities(saved)&referenced:
                continue
            # The matrix lock is held; refuse a journal changed during inspection.
            if digest(path)!=before:
                raise ValueError('Checkpoint changed during empty-journal cleanup')
            path.unlink()
            print('Removed empty checkpoint (no campaign output): '+str(path.relative_to(ROOT)),flush=True)
        except (OSError,ValueError,KeyError,TypeError) as exc:
            print('Retaining checkpoint '+path.name+': '+str(exc),flush=True)


def run_matrix(argv=None):
    global _shutdown_state, _shutdown_forwarded, _shutdown_slot
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--dry-run', action='store_true', help='print commands only; no state, Docker or hardware')
    parser.add_argument('--new-matrix', action='store_true', help='start a separate matrix; preserve previous checkpoints/results')
    parser.add_argument('--resume-state', type=Path, help='select a checkpoint if several matrices are unfinished')
    parser.add_argument('--retry-failed', action='store_true', help='explicitly discard and retry a failed slot (not an automatic success retry)')
    parser.add_argument('--mldsa-special-only',action='store_true',
                        help='twelve A1.1, A1.2, A3 and A2 campaigns for ML-DSA-44/65/87')
    parser.add_argument('--full-and-special',action='store_true',
                        help='36 baseline campaigns plus 12 ML-DSA special cases with one pinned ELF')
    parser.add_argument('--elf', type=Path, default=ROOT/'firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf')
    parser.add_argument('--image')
    parser.add_argument('--signature-fixtures', type=Path)
    parser.add_argument('--warmups', type=int, default=5)
    parser.add_argument('--handshakes', type=int, default=30)
    parser.add_argument('--no-meter', '--functional-only', dest='no_meter', action='store_true',
                        help='measure TLS without V3PWR current capture')
    args, forwarded = parser.parse_known_args(argv)
    if args.no_meter:
        forwarded.append('--no-meter')
    if args.mldsa_special_only and args.full_and_special:
        parser.error('Choose --mldsa-special-only or --full-and-special')
    _shutdown_forwarded=forwarded
    forbidden = {'--signature','--scenario-choice','--campaign-id','--legacy-reset',
                 '--pq-x509-only',
                 '--prepare-signatures','--calibrate-sync','--check-x509-depths'}
    for value in forwarded:
        if value.split('=',1)[0] in forbidden:
            parser.error('Matrix controls signature/scenario/IDs: '+value)
    if args.new_matrix and args.resume_state:
        parser.error('--new-matrix and --resume-state cannot be combined')
    if args.warmups < 0 or args.warmups > 32 or args.handshakes < 1 or args.warmups+args.handshakes > 128:
        parser.error('Require 0..32 warmups, >=1 measured, <=128 total')
    args.elf = args.elf.expanduser().resolve()
    plan = campaign_plan(args.mldsa_special_only,args.full_and_special)
    common = ['--elf',str(args.elf),'--warmups',str(args.warmups),'--handshakes',str(args.handshakes),*forwarded]
    if args.dry_run:
        if args.image:
            common += ['--image', args.image]
        if args.signature_fixtures:
            common += ['--signature-fixtures', str(args.signature_fixtures)]
        for slot in plan:
            print(shlex.join([str(ROOT/'bin/stm32-measure'),'--signature',slot['signature'],
                              '--scenario-choice',str(slot['scenario']),*common]))
        return 0
    artifacts = ROOT/'artifacts'
    folder = artifacts/'matrix'
    if artifacts.is_symlink() or folder.is_symlink():
        raise ValueError('Matrix state must stay inside the repository artifacts directory')
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = folder/'matrix.lock'
    if lock_path.is_symlink():
        raise ValueError('Unsafe matrix lock')
    with lock_path.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not args.resume_state:
            prune_empty_checkpoints(folder)
        if args.resume_state:
            state_path = args.resume_state.expanduser().absolute()
            if state_path.parent != folder:
                raise ValueError('--resume-state must name a checkpoint in artifacts/matrix')
        else:
            unfinished = []
            for path in folder.glob('matrix-*.json'):
                saved = read_json(path)
                selection = ('full-and-special' if args.full_and_special else
                             'mldsa-special' if args.mldsa_special_only else None)
                if (saved.get('status') != 'complete' and
                        (saved.get('context') or {}).get('matrix_selection') == selection):
                    unfinished.append(path)
            unfinished.sort(reverse=True)
            if not args.new_matrix and len(unfinished) > 1:
                print('Unfinished matrices (newest first):',flush=True)
                for index,path in enumerate(unfinished,1):
                    saved=read_json(path)
                    slots=saved.get('slots',[])
                    done=sum(slot.get('status')=='complete' for slot in slots)
                    remaining=next((slot for slot in slots if slot.get('status')!='complete'),None)
                    detail=('; next: '+remaining['signature']+' / '+remaining['case']) if remaining else ''
                    changed=[]
                    for name,expected in (saved.get('context',{}).get('source_sha256') or {}).items():
                        if name in ('host/campaign_matrix.py','bin/stm32-campaign-matrix') or (name.startswith('host/') and Path(name).name.startswith('test_')):
                            continue
                        source=ROOT/name
                        if not source.is_file() or digest(source)!=expected:
                            changed.append(name)
                    note='; measurement code changed' if changed else ''
                    print(f'  {index}. {path.name} — {done}/{len(slots)} complete; {saved.get("status")}{detail}{note}',flush=True)
                print('  n. Start a new matrix with current code (keep previous results)\n  q. Cancel',flush=True)
                choice=input('Select matrix number / n / q: ').strip().lower()
                if choice=='n':
                    args.new_matrix=True
                    state_path=None
                elif choice.isdigit() and 1<=int(choice)<=len(unfinished):
                    state_path=unfinished[int(choice)-1]
                else:
                    print('Selection cancelled; no campaign output changed.',flush=True)
                    return 0
            else:
                state_path = unfinished[0] if unfinished and not args.new_matrix else None
        state = read_json(state_path) if state_path else None
        _shutdown_state=state
        recorded_image = (state or {}).get('context',{}).get('image_id')
        image = require_local_image(args.image or recorded_image or 'mt-tls-lab:local')
        context = snapshot(args,image,forwarded)
        if state:
            # JSON normalizes tuples to lists.
            context = comparable_context(context)
            previous = comparable_context(state.get('context', {}))
            # Older filter incorrectly omitted firmware files named test_*.c/h.
            # Restore only missing firmware-test pins. The exact compiled ELF
            # and every previously retained experimental pin must still match.
            restored = [name for name in context['source_sha256']
                        if name not in previous['source_sha256'] and
                        name.startswith('firmware/') and Path(name).name.startswith('test_')]
            if restored and previous.get('firmware_sha256') == context['firmware_sha256']:
                for name in restored:
                    previous['source_sha256'][name] = context['source_sha256'][name]
            if state.get('schema') != 1 or previous != context:
                changes=[]
                for key in sorted(set(previous)|set(context)):
                    if previous.get(key)==context.get(key):
                        continue
                    if key in ('source_sha256','input_sha256'):
                        before=previous.get(key) or {};after=context.get(key) or {}
                        changes.extend(key+': '+name for name in sorted(set(before)|set(after)) if before.get(name)!=after.get(name))
                    else:
                        changes.append(key)
                for change in changes:
                    print('  Changed pinned input: '+change,flush=True)
                raise ValueError('Resume refused: pinned inputs changed. Nothing deleted. Select n or --new-matrix for current code; previous results are preserved.')
            if [{k:s[k] for k in ('signature','scenario','case')}
                | ({'repetition':s['repetition']} if 'repetition' in s else {})
                for s in state['slots']] != plan:
                raise ValueError('Checkpoint plan differs; nothing deleted')
            if restored:
                state.setdefault('recovery_migrations', []).append(dict(utc=timestamp(),
                    reason='Restore omitted firmware-test source pins; compiled ELF unchanged', files=restored))
            state['context'] = context
            for slot in state['slots']:
                if slot['status'] == 'complete':
                    _,directory,_=slot_paths(slot)
                    path=directory/'campaign.json'
                    if not path.is_file() or digest(path) != slot['report_sha256']:
                        raise ValueError('Completed campaign evidence changed/missing; nothing deleted')
                    if not complete_for_context(read_json(path), context):
                        if args.no_meter:
                            raise ValueError('Completed board-only campaign has invalid power mode; nothing deleted')
                        state.setdefault('excluded_incomplete_power', []).append(dict(slot,
                            excluded_utc=timestamp(), reason='Complete loss-free current capture required; original output preserved'))
                        print('Requeueing incomplete current capture; cleanup confirmation required: '+slot['campaign_id'],flush=True)
                        state.setdefault('pending_power_cleanup',[]).append(dict(slot))
                        for key in ('report_sha256','recovered_from_existing','exit_code'):
                            slot.pop(key,None)
                        slot.update(status='pending',campaign_id=None)
                        state['status']='running'
                    elif not completed(slot,context):
                        raise ValueError('Completed campaign configuration/results mismatch; nothing deleted')
        else:
            state_path = folder/('matrix-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8]+'.json')
            context = comparable_context(context)
            state = dict(schema=1,status='running',created_utc=timestamp(),context=context,
                         slots=[dict(slot,status='pending',campaign_id=None) for slot in plan])
            save(state_path,state)
        _shutdown_state=state
        if not args.new_matrix:
            # Preserve checkpoint evidence; do not import earlier campaigns.
            cleanup_incomplete_current(state_path,state)
        print('Matrix checkpoint: '+str(state_path.relative_to(ROOT)),flush=True)
        print('ELF SHA-256: '+context['firmware_sha256']+' (file identity; flashed bytes not verified)',flush=True)
        common += ['--image',image,'--signature-fixtures',context['signature_bundle']]
        thermal_ready=False
        thermal_reference=None
        for index,slot in enumerate(state['slots']):
            if slot['status'] == 'complete':
                continue
            if comparable_context(snapshot(args,image,forwarded)) != state['context']:
                raise ValueError('Pinned inputs changed; matrix stopped before launch/deletion')
            if slot['campaign_id']:
                if completed(slot,context):
                    _,directory,_=slot_paths(slot)
                    slot.update(status='complete',report_sha256=digest(directory/'campaign.json'))
                    save(state_path,state)
                    continue
                if slot['status'] == 'failed' and not args.retry_failed:
                    raise ValueError('Previous slot failed. Evidence retained; use --retry-failed to explicitly discard/retry it.')
                if slot['status'] == 'unsafe-stop':
                    raise ValueError('Previous shutdown was forced; inspect orphan resources before recovery')
                erase_partial(slot,state_path,state)
            slot.update(status='running',campaign_id=uuid.uuid4().hex[:16])
            _,reserved_measurement,reserved_pcap=slot_paths(slot)
            if reserved_measurement.exists() or reserved_pcap.exists():
                raise ValueError('Campaign ID collision; refusing to claim existing evidence')
            state['status']='running'
            save(state_path,state)
            print(f"=== Campaign {index+1}/{len(plan)}: {slot['signature']}; scenario {slot['scenario']} ===",flush=True)
            command=[str(ROOT/'bin/stm32-measure'),'--signature',slot['signature'],
                     '--scenario-choice',str(slot['scenario']),'--campaign-id',slot['campaign_id'],*common]
            if thermal_ready and not args.no_meter:
                command += ['--meter-settle-seconds','0']
                if thermal_reference is not None:
                    command += ['--meter-reference-c',str(thermal_reference)]
            _shutdown_slot=slot
            try:
                code,interrupted=run_child(command)
            except RuntimeError:
                slot['status']='unsafe-stop';state['status']='interrupted';save(state_path,state)
                raise
            if code == 0 and completed(slot,context):
                _,directory,_=slot_paths(slot)
                if not args.no_meter:
                    thermal_ready=True
                    report=read_json(directory/'campaign.json')
                    capture=(report.get('power') or {}).get('capture') or {}
                    conditioning=capture.get('meter_conditioning') or {}
                    thermal_reference=conditioning.get('reference_temperature_c',thermal_reference)
                    state.setdefault('temperature_history',[]).append(dict(campaign_id=slot['campaign_id'],
                        signature=slot['signature'],scenario=slot['scenario'],reference_temperature_c=thermal_reference,
                        before=conditioning.get('temperature_after_calibration'),
                        after=capture.get('temperature_after_acquisition'),
                        rise_c=capture.get('temperature_rise_during_acquisition_c'),
                        cooldown_elapsed_s=conditioning.get('cooldown_elapsed_s')))
                slot.update(status='complete',report_sha256=digest(directory/'campaign.json'))
                save(state_path,state)
                continue
            slot['status']='interrupted' if interrupted or code in (130,-signal.SIGINT) else 'failed'
            state['status']=slot['status'];slot['exit_code']=code
            save(state_path,state)
            print('Progress saved. Rerun the same command to resume; completed campaigns will be skipped.',flush=True)
            return 130 if slot['status']=='interrupted' else 1
        state['status']='complete';save(state_path,state)
        print('Matrix complete; all campaigns retained.',flush=True)
        return 0


_shutdown_requested=False
_shutdown_state=None
_shutdown_forwarded=[]
_shutdown_slot=None


def shutdown_matrix_meter():
    from graceful_shutdown import power_off_meter
    if any(value in ('--no-meter','--functional-only') for value in _shutdown_forwarded):
        return
    for index,value in enumerate(_shutdown_forwarded):
        if value=='--meter-backend=external' or (value=='--meter-backend' and
                index+1<len(_shutdown_forwarded) and _shutdown_forwarded[index+1]=='external'):
            return
    port=identity=None
    state=_shutdown_state or {}
    # The active slot or last completed slot identifies the meter used by this matrix.
    known=[item for item in state.get('slots',[]) if item.get('campaign_id')]
    ordered=([_shutdown_slot] if _shutdown_slot is not None else [])
    ordered += [item for item in known if item.get('status') in ('running','interrupted','failed')]
    ordered += list(reversed(known))
    for slot in ordered:
        _,directory,_=slot_paths(slot)
        paths=[directory/'power/capture.json',directory/'campaign.json']
        for path in paths:
            if not path.is_file():
                continue
            try:
                saved=read_json(path)
                capture=((saved.get('power') or {}).get('capture') or {}) if path.name=='campaign.json' else saved
                if capture.get('port') and capture.get('identity'):
                    port,identity=capture['port'],capture['identity'];break
            except (OSError,ValueError,KeyError,TypeError):
                continue
        if port:break
    if port is None:
        for index,value in enumerate(_shutdown_forwarded):
            if value.startswith('--meter-port='):
                port=value.split('=',1)[1]
            elif value=='--meter-port' and index+1<len(_shutdown_forwarded):
                port=_shutdown_forwarded[index+1]
    power_off_meter(ROOT,port,identity)


def main(argv=None):
    global _shutdown_requested, _shutdown_state, _shutdown_forwarded, _shutdown_slot
    _shutdown_requested=False;_shutdown_state=None;_shutdown_forwarded=[];_shutdown_slot=None
    previous={kind:signal.getsignal(kind) for kind in (signal.SIGINT,signal.SIGTERM)}
    def interrupt(signum, frame):
        global _shutdown_requested
        _shutdown_requested=True
        for kind in previous:
            signal.signal(kind,signal.SIG_IGN)
        raise KeyboardInterrupt
    for kind in previous:
        signal.signal(kind,interrupt)
    try:
        return run_matrix(argv)
    except (KeyboardInterrupt,EOFError):
        _shutdown_requested=True
        for kind in previous:
            signal.signal(kind,signal.SIG_IGN)
        print('\nMatrix stopped; checkpoint retained.',flush=True)
        return 130
    finally:
        try:
            if _shutdown_requested:
                for kind in previous:
                    signal.signal(kind,signal.SIG_IGN)
                shutdown_matrix_meter()
        finally:
            for kind,handler in previous.items():
                signal.signal(kind,handler)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print('\nMatrix stopped; saved running slot will be checked on restart.',file=sys.stderr)
        raise SystemExit(130)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError) as exc:
        print('Matrix stopped: '+str(exc),file=sys.stderr)
        raise SystemExit(1)
