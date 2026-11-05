"""Generate/check signature credentials using the pinned runner Docker image."""
import json
import os
from pathlib import Path
import subprocess
import uuid

from docker_preflight import require_local_image

TOOL = '/opt/stm32-lab/docker/credential_tool.py'
OPENSSL = '/opt/mtc/openssl.sh'


def image_identity(args):
    if not getattr(args,'credential_image_id',None):
        args.credential_image_id = require_local_image(getattr(args,'image',None) or 'mt-tls-lab:local')
        # Keep subsequent TLS preparation on this same image; ignore stale saved IDs.
        args.image = args.credential_image_id
    return args.credential_image_id


def mount(source, target, readonly=True):
    source = Path(source).resolve()
    if ',' in str(source):
        raise ValueError('Docker bind source contains a comma: '+str(source))
    return ['--mount','type=bind,source='+str(source)+',target='+target+(',readonly' if readonly else '')]


def base_command(args):
    return ['docker','run','--rm','--init','--network','none','--read-only',
            '--cap-drop','ALL','--security-opt','no-new-privileges',
            '--user',str(os.getuid())+':'+str(os.getgid()),
            '--tmpfs','/tmp:rw,noexec,nosuid,size=64m']


def execute_container(command, timeout, **options):
    name = 'stm32-credentials-'+uuid.uuid4().hex
    command = command[:2]+['--name',name]+command[2:]
    try:
        return subprocess.run(command,timeout=timeout,**options)
    except (subprocess.TimeoutExpired,KeyboardInterrupt):
        try:
            removed = subprocess.run(['docker','rm','--force',name],capture_output=True,text=True,timeout=15)
            if removed.returncode:
                print('  Credential container cleanup not confirmed: '+name)
        except (OSError,subprocess.SubprocessError):
            print('  Credential container cleanup not confirmed: '+name)
        raise


def json_check(args, action, signature, bindings=(), extra=()):
    identity = image_identity(args)
    tool = Path(__file__).resolve().parents[1]/'docker/credential_tool.py'
    command = base_command(args)+mount(tool,TOOL)+list(bindings)+['--entrypoint','python3',identity,
              TOOL,action,'--signature',signature,*extra]
    completed = execute_container(command,120,capture_output=True,text=True)
    if completed.returncode:
        raise ValueError('Docker credential check failed. Rebuild docker/Dockerfile if tools are missing.\n'+
                         completed.stdout[-2000:]+'\n'+completed.stderr[-2000:])
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    if not lines:
        raise ValueError('Container did not return credential toolchain identity')
    result = json.loads(lines[-1])
    if (not isinstance(result,dict) or not isinstance(result.get('openssl_version'),str) or
            result.get('source_commit') is not None and not isinstance(result['source_commit'],str)):
        raise ValueError('Invalid container credential toolchain identity')
    result['image_id'] = identity
    return result


def probe_container(args, scope, signature):
    result = json_check(args,'probe','ml-dsa' if scope=='ml-dsa-a2' else
                        'all' if scope=='all-a2' else scope if scope in ('all','ml-dsa') else signature)
    print('  Credential Docker image: '+result['image_id'])
    print('  Credential OpenSSL (Docker): '+result['openssl_version'])
    return result


def generate_container(args, source, destination, scope, signature):
    identity = image_identity(args)
    destination.parent.mkdir(parents=True,exist_ok=True)
    generator = Path(__file__).with_name('build_signature_fixtures.py')
    command = base_command(args)+mount(source/'src/mtc','/encoder/src/mtc')+\
              mount(generator,'/opt/stm32-lab/host/build_signature_fixtures.py')+\
              mount(destination.parent,'/output',False)+['--entrypoint','python3',identity,
              '/opt/stm32-lab/host/build_signature_fixtures.py','--mt-source','/encoder',
              '--output','/output/'+destination.name,'--openssl',OPENSSL,
              '--signature','ml-dsa' if scope=='ml-dsa-a2' else
              'all' if scope=='all-a2' else scope if scope in ('all','ml-dsa') else signature,
              *(['--a2-coverage-pair'] if scope in ('ml-dsa-a2','all-a2') else []),
              '--container-image-id',identity]
    return execute_container(command,1800)


def checked_container_key(args, key, expected, signature):
    result = json_check(args,'check-key',signature,mount(key,'/private/server-key.pem'),
                        ['--key','/private/server-key.pem','--expected-sha256',expected])
    if result.get('server_spki_sha256') != expected:
        raise ValueError('Container did not confirm the expected server public key digest')
    return result
