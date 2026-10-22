#!/usr/bin/env python3
"""Generate isolated X.509 fixtures using the existing LAB CA.
User runs this locally; existing certs/ and firmware trust are never changed.
Requires cryptography in the active Python environment.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--ca-dir', type=Path,
                    default=Path(__file__).resolve().parent / 'certs')
    ap.add_argument('--output', type=Path,
                    default=Path(__file__).resolve().parent / 'verification_certs')
    args = ap.parse_args()
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    except ImportError:
        ap.error('Install cryptography>=42 in the active environment')
    ca = x509.load_pem_x509_certificate((args.ca_dir / 'ca.pem').read_bytes())
    ca_key = serialization.load_pem_private_key(
        (args.ca_dir / 'ca-key.pem').read_bytes(), password=None)
    def public_bytes(key):
        return key.public_bytes(serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo)
    if public_bytes(ca.public_key()) != public_bytes(ca_key.public_key()):
        ap.error('CA certificate and private key do not match')
    now = datetime.now(timezone.utc).replace(microsecond=0)
    before = getattr(ca, 'not_valid_before_utc', None)
    after = getattr(ca, 'not_valid_after_utc', None)
    if before is None or after is None:
        before = ca.not_valid_before.replace(tzinfo=timezone.utc)
        after = ca.not_valid_after.replace(tzinfo=timezone.utc)
    if not before <= now < after:
        ap.error('Existing lab CA is not currently valid; check Mac time and baseline CA')
    if after <= now + timedelta(days=3):
        ap.error('Existing lab CA must have more than three days remaining')
    if args.output.exists():
        ap.error('Output exists; preserve it and choose a NEW --output folder')
    os.umask(0o077)
    args.output.mkdir(parents=True)

    alien_key = ec.generate_private_key(ec.SECP256R1())
    alien_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                            'Untrusted Verification Test CA')])
    alien = (x509.CertificateBuilder().subject_name(alien_name).issuer_name(alien_name)
        .public_key(alien_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False),
            critical=True)
        .sign(alien_key, hashes.SHA256()))
    (args.output / 'untrusted-ca.pem').write_bytes(alien.public_bytes(serialization.Encoding.PEM))
    server_key = ec.generate_private_key(ec.SECP256R1())
    (args.output / 'server-key.pem').write_bytes(server_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    # Never export or replace the trusted CA key. Only use it to sign these fixtures.
    valid_before = now - timedelta(minutes=5)
    valid_after = min(now + timedelta(days=2), after - timedelta(minutes=1))
    cases = {
        'valid': (ca, ca_key, 'stm32-lab.local', valid_before, valid_after, 0),
        'wrong-ca': (alien, alien_key, 'stm32-lab.local', valid_before, valid_after, -188),
        'wrong-name': (ca, ca_key, 'other.stm32-lab.local', valid_before, valid_after, -322),
        'expired': (ca, ca_key, 'stm32-lab.local', now - timedelta(days=2),
                    now - timedelta(days=1), -151),
        'future': (ca, ca_key, 'stm32-lab.local', now + timedelta(days=1),
                   now + timedelta(days=2), -150),
    }
    manifest = {'created_utc': now.isoformat(),
        'trusted_ca_sha256': hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest(),
        'cases': {}}
    for label, (issuer, issuer_key, dns_name, nb, na, error) in cases.items():
        cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)]))
            .issuer_name(issuer.subject).public_key(server_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb).not_valid_after(na)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False),
                critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
            .sign(issuer_key, hashes.SHA256()))
        (args.output / f'{label}.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        manifest['cases'][label] = {
            'dns_name': dns_name, 'not_before_utc': nb.isoformat(), 'not_after_utc': na.isoformat(),
            'expected_wolfssl_error': error,
            'certificate_sha256': hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()}
    (args.output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print('Created isolated fixtures in', args.output.resolve())
    print('Trusted CA SHA256:', manifest['trusted_ca_sha256'])
    print('Existing certs/, firmware CA header and global trust settings were not changed.')
    print('Keep this fixture directory private. Use the suite soon: its valid leaf lasts two days.')


if __name__ == '__main__':
    main()
