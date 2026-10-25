"""Select pinned X.509 chain fixtures without changing profile roots or MTC."""
import hashlib
import json
from pathlib import Path
import uuid
from datetime import datetime, timezone

from credential_container import base_command, image_identity, mount, execute_container
from signature_setup import encoder_checkout


def ensure_depth(args, root, source, depth, create=True):
    if depth not in (2,3,4):raise ValueError('X.509 depth must be 2, 3 or 4')
    if depth==2:return source/'x509',None
    source_hash=hashlib.sha256((source/'manifest.json').read_bytes()).hexdigest()
    parent=root/'artifacts/x509-chains';parent.mkdir(parents=True,exist_ok=True)
    stem=source.name+'-'+source_hash[:16]
    for candidate in sorted(parent.glob(stem+'*')):
        try:
            data=checked_manifest(candidate,source_hash)
            return candidate/('D'+str(depth)),data
        except (OSError,ValueError,KeyError,TypeError):pass
    if not create:
        raise ValueError('Prepared X.509 chain fixtures are missing or changed; rerun --prepare-signatures all before starting a campaign')
    target=parent/(stem+'-'+uuid.uuid4().hex[:8])
    encoder=encoder_checkout(args,root);image=image_identity(args)
    command=base_command(args)+mount(source,'/profile')+mount(encoder/'src/mtc','/encoder/src/mtc')+\
        mount(parent,'/output',False)+['--entrypoint','python3',image,
        '/opt/stm32-lab/host/build_x509_depths.py','--profile','/profile',
        '--output','/output/'+target.name,'--mt-source','/encoder']
    print('  Preparing X.509 D=3/4 in Docker with the existing root and server key.')
    result=execute_container(command,1800)
    if result.returncode:raise ValueError('X.509 depth generation failed; partial output preserved at '+str(target))
    return target/('D'+str(depth)),checked_manifest(target,source_hash)


def checked_manifest(folder, source_hash):
    data=json.loads((folder/'manifest.json').read_text())
    if data['source_profile_sha256']!=source_hash:raise ValueError('X.509 chain source mismatch')
    for name,digest in data['files'].items():
        path=folder/name
        if not path.resolve().is_relative_to(folder.resolve()) or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
            raise ValueError('X.509 depth fixture changed: '+name)
    return data


def check_depths(args,root,source):
    selected,_=ensure_depth(args,root,source,3)
    parent=root/'artifacts/x509-depth-checks';parent.mkdir(parents=True,exist_ok=True)
    name='check-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
    image=image_identity(args)
    command=base_command(args)+mount(source/'x509','/base')+mount(selected.parent,'/depths')+\
        mount(parent,'/output',False)+['--entrypoint','python3',image,
        '/opt/stm32-lab/host/verify_x509_depths.py','--base','/base','--depths','/depths','--output','/output/'+name]
    result=execute_container(command,300)
    print('  X.509 depth verification evidence: '+str(parent/name))
    if result.returncode:raise ValueError('X.509 chain TLS verification failed; inspect the saved logs')
    print('  Docker TLS depth checks passed; STM32/wolfSSL validation is a separate operator test.')
