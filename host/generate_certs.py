#!/usr/bin/env python3
"""Generate fresh lab CA + ECDSA server cert and public CA firmware header.
Runs the user's openssl binary. Refuses to overwrite an existing certs folder.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--openssl', default='openssl')
    args = ap.parse_args()
    if shutil.which(args.openssl) is None:
        ap.error('openssl was not found; supply its path with --openssl')
    base = Path(__file__).resolve().parent
    certs = base / 'certs'
    if certs.exists():
        ap.error('certs already exists; keep it and use the existing CA header, '
                 'or extract a fresh package in a separate folder')
    os.umask(0o077)
    certs.mkdir()
    (certs / 'ca.cnf').write_text('''[req]
prompt = no
distinguished_name = dn
x509_extensions = ca_ext
[dn]
CN = STM32 UART Laboratory CA
[ca_ext]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
''')
    (certs / 'server.cnf').write_text('''[req]
prompt = no
distinguished_name = dn
[dn]
CN = stm32-lab.local
[server_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:stm32-lab.local
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
''')
    def run(*arguments):
        subprocess.run([args.openssl, *arguments], cwd=certs, check=True)
    run('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'ca-key.pem')
    run('req', '-new', '-x509', '-key', 'ca-key.pem', '-sha256', '-days', '30',
        '-config', 'ca.cnf', '-out', 'ca.pem')
    run('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'server-key.pem')
    run('req', '-new', '-key', 'server-key.pem', '-config', 'server.cnf',
        '-out', 'server.csr')
    run('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca-key.pem',
        '-CAcreateserial', '-sha256', '-days', '7', '-extfile', 'server.cnf',
        '-extensions', 'server_ext', '-out', 'server.pem')
    run('x509', '-in', 'ca.pem', '-outform', 'DER', '-out', 'ca.der')
    run('verify', '-CAfile', 'ca.pem', 'server.pem')
    data = (certs / 'ca.der').read_bytes()
    header = base.parent / 'firmware' / 'wolfSSL_TLS13' / 'tls13_lab' / 'lab_ca_der.h'
    lines = ['/* Public lab CA only. Never copy private keys into firmware. */',
             '#ifndef LAB_CA_DER_H', '#define LAB_CA_DER_H',
             'static const unsigned char lab_ca_der[] = {']
    for i in range(0, len(data), 12):
        lines.append('    ' + ', '.join(f'0x{b:02x}' for b in data[i:i+12]) + ',')
    lines += ['};', '#endif', '']
    header.write_text('\n'.join(lines))
    print('Created:', header)
    print('Server certificate: 7 days. CA: 30 days. Check that the Mac UTC time is correct.')
    print('Keep certs private keys on the Mac; no system trust settings were changed.')


if __name__ == '__main__':
    main()
