"""Credential capability and public-key checks inside the runner image only."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, '/opt/stm32-lab/host')
from signature_openssl import select_openssl, resolve_key_algorithms
from signature_profiles import PROFILES, profile

OPENSSL = '/opt/mtc/openssl.sh'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('probe','check-key'))
    parser.add_argument('--signature', required=True)
    parser.add_argument('--key', type=Path)
    parser.add_argument('--expected-sha256')
    args = parser.parse_args()
    profiles = (PROFILES if args.signature=='all' else
                [p for p in PROFILES if p.name.startswith('ML-DSA-')]
                if args.signature=='ml-dsa' else [profile(args.signature)])
    executable = select_openssl(OPENSSL, profiles, fixed_toolchain=True)
    version = subprocess.run([executable,'version'],capture_output=True,text=True,check=True,timeout=15)
    source = Path('/opt/openssl/SOURCE_COMMIT')
    patch_pin = Path('/opt/openssl-mtc/MTC_SHA256')
    result = dict(openssl_version=version.stdout.strip(),openssl_path=executable,
                  key_algorithms=resolve_key_algorithms(executable,profiles),
                  source_commit=source.read_text().strip() if source.is_file() else None,
                  mtc_patch_sha256=patch_pin.read_text().strip() if patch_pin.is_file() else None)
    if args.action=='check-key':
        if not args.key or not args.expected_sha256:
            parser.error('check-key requires a key and expected public SPKI digest')
        exported = subprocess.run([executable,'pkey','-in',str(args.key),'-passin','pass:',
                                   '-pubout','-outform','DER'],stdin=subprocess.DEVNULL,
                                  capture_output=True,timeout=15)
        if exported.returncode or not exported.stdout or len(exported.stdout)>8192:
            raise ValueError('Cannot export the selected server public key inside Docker')
        digest = hashlib.sha256(exported.stdout).hexdigest()
        if digest != args.expected_sha256:
            raise ValueError('Server key does not match the selected public credential')
        result['server_spki_sha256'] = digest
    print(json.dumps(result))


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print('Container credential check failed: '+str(exc),file=sys.stderr)
        raise SystemExit(1)
