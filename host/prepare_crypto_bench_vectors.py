#!/usr/bin/env python3
"""Generate PUBLIC isolated-verification vectors from existing signature fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from signature_profiles import CAMPAIGN_PROFILES


def tlv(data, pos):
    if pos+2 > len(data):
        raise ValueError('Truncated DER')
    tag = data[pos]
    length = data[pos+1]
    header = 2
    if length & 0x80:
        count = length & 0x7f
        if not 1 <= count <= 4 or pos+2+count > len(data):
            raise ValueError('Invalid DER length')
        length = int.from_bytes(data[pos+2:pos+2+count], 'big')
        header += count
    end = pos+header+length
    if end > len(data):
        raise ValueError('Truncated DER value')
    return tag, pos+header, end


def spki_public_bits(data):
    tag, start, end = tlv(data, 0)
    if tag != 0x30 or end != len(data):
        raise ValueError('Invalid SPKI')
    _, _, after_alg = tlv(data, start)
    tag, body, after_bits = tlv(data, after_alg)
    if tag != 0x03 or after_bits != end or data[body] != 0:
        raise ValueError('Invalid SPKI BIT STRING')
    return data[body+1:after_bits]


def c_array(name, data):
    lines = [f'static const unsigned char {name}[] = {{']
    for i in range(0, len(data), 16):
        lines.append('    '+', '.join(f'0x{value:02x}' for value in data[i:i+16])+',')
    lines.append('};')
    return '\n'.join(lines)


def generate(bundle, output, openssl='openssl'):
    manifest = json.loads((bundle/'manifest.json').read_text())
    available = {p.name for p in bundle.glob('profile-*') if p.is_dir()}
    expected = {f'profile-{p.id:02d}' for p in CAMPAIGN_PROFILES}
    if available != expected:
        raise ValueError(f'Profile set mismatch; missing={sorted(expected-available)} extra={sorted(available-expected)}')
    chunks = ['/* Generated public-only vectors. No signing key is included. */',
              '#ifndef LAB_CRYPTO_BENCH_VECTORS_H', '#define LAB_CRYPTO_BENCH_VECTORS_H',
              '#include <stdint.h>',
              'typedef struct { unsigned profile; const unsigned char *key; uint32_t key_len; '
              'const unsigned char *message; uint32_t message_len; '
              'const unsigned char *signature; uint32_t signature_len; } LabCryptoBenchVector;']
    entries = []
    for profile in CAMPAIGN_PROFILES:
        folder = bundle/f'profile-{profile.id:02d}'
        pem = folder/'verify-public.pem'
        message = (folder/'signing-input.tmp').read_bytes()
        signature = (folder/'signature.tmp').read_bytes()
        command = [openssl, 'pkeyutl','-verify','-rawin','-pubin','-inkey',str(pem),
                   '-in',str(folder/'signing-input.tmp'),'-sigfile',str(folder/'signature.tmp')]
        if profile.id < 3:
            command += ['-digest', ('sha256','sha384','sha512')[profile.id]]
        subprocess.run(command, check=True, capture_output=True)
        der = subprocess.run([openssl,'pkey','-pubin','-in',str(pem),'-outform','DER'],
                             check=True,capture_output=True).stdout
        key = spki_public_bits(der) if profile.id >= 6 else der
        prefix = f'lab_crypto_sig_{profile.id}'
        chunks += [c_array(prefix+'_key', key), c_array(prefix+'_message', message),
                   c_array(prefix+'_signature', signature)]
        entries.append(f'    {{{profile.id}, {prefix}_key, sizeof({prefix}_key), '
                       f'{prefix}_message, sizeof({prefix}_message), '
                       f'{prefix}_signature, sizeof({prefix}_signature)}},')
    chunks.append('static const LabCryptoBenchVector lab_crypto_bench_vectors[] = {')
    chunks.extend(entries)
    chunks.extend(['};', '#define LAB_CRYPTO_BENCH_VECTOR_COUNT '
                   '(sizeof(lab_crypto_bench_vectors)/sizeof(lab_crypto_bench_vectors[0]))', '#endif'])
    content='\n\n'.join(chunks)+'\n'
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists() and output.read_text() != content:
        raise ValueError('Existing vector header differs; use a fresh output path')
    output.write_text(content)
    return dict(header=str(output), sha256=hashlib.sha256(content.encode()).hexdigest(),
                profiles=len(entries), source_manifest_sha256=hashlib.sha256((bundle/'manifest.json').read_bytes()).hexdigest())


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--openssl',default='openssl')
    args=parser.parse_args()
    print(json.dumps(generate(args.bundle,args.output,args.openssl),indent=2))


if __name__=='__main__':
    main()
