"""Public-certificate OpenSSL operations in a pinned local Docker image."""
import base64
from functools import lru_cache
import json

from credential_container import base_command, execute_container
from docker_preflight import require_local_image


@lru_cache(maxsize=16)
def checked_image(image):
    identity = require_local_image(image)
    if image.startswith('sha256:') and image != identity:
        raise ValueError('Recorded analysis image identity mismatch')
    return identity


SCRIPT = r"""
import base64, json, pathlib, subprocess, sys, tempfile
request = json.load(sys.stdin)
decode = lambda value: base64.b64decode(value, validate=True)
arguments = request['arguments']
with tempfile.TemporaryDirectory(prefix='public-certs-') as folder:
    folder = pathlib.Path(folder)
    if request['ca']:
        (folder/'root.pem').write_bytes(decode(request['ca']))
        (folder/'leaf.der').write_bytes(decode(request['data']))
        # Convert only the received public leaf, never a private key.
        pem = b'-----BEGIN CERTIFICATE-----\n'+base64.encodebytes(decode(request['data']))+b'-----END CERTIFICATE-----\n'
        (folder/'leaf.pem').write_bytes(pem)
        arguments = ['verify', '-CAfile', str(folder/'root.pem'), '-no-CApath',
                     '-no-CAstore', '-no_check_time', '-purpose', 'sslserver']
        if request['intermediates']:
            chain = b''.join(b'-----BEGIN CERTIFICATE-----\n'+base64.encodebytes(decode(cert))+
                             b'-----END CERTIFICATE-----\n' for cert in request['intermediates'])
            (folder/'chain.pem').write_bytes(chain)
            arguments += ['-untrusted', str(folder/'chain.pem')]
        arguments += [str(folder/'leaf.pem')]
        data = None
    else:
        data = decode(request['data'])
    result = subprocess.run(['/opt/mtc/openssl.sh', *arguments], input=data,
                            capture_output=True, timeout=30)
    print(json.dumps(dict(returncode=result.returncode,
          stdout=base64.b64encode(result.stdout).decode(),
          stderr=base64.b64encode(result.stderr).decode())))
"""


@lru_cache(maxsize=256)
def public_openssl(image, arguments, data, ca=b'', intermediates=()):
    """Cache repeated checks by immutable image and exact public input bytes."""
    from subprocess import CompletedProcess
    identity = checked_image(image)
    encode = lambda value: base64.b64encode(value).decode('ascii')
    request = dict(arguments=list(arguments), data=encode(data), ca=encode(ca),
                   intermediates=[encode(cert) for cert in intermediates])
    command = base_command(None)+['-i', '--entrypoint', 'python3', identity, '-c', SCRIPT]
    result = execute_container(command, 60, input=json.dumps(request).encode(), capture_output=True)
    if result.returncode:
        raise ValueError('Docker OpenSSL analysis failed: '+result.stderr.decode(errors='replace')[-2000:])
    try:
        output = json.loads(result.stdout)
        return CompletedProcess(command, int(output['returncode']),
                                base64.b64decode(output['stdout'], validate=True),
                                base64.b64decode(output['stderr'], validate=True))
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError('Invalid Docker OpenSSL analysis response') from exc
