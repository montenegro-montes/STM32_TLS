"""Select a current private X.509 fixture suite or create a new isolated one."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import uuid


CASES = ('valid', 'wrong-ca', 'wrong-name', 'expired', 'future')
EXPECTED_ERRORS = {'valid': 0, 'wrong-ca': -188, 'wrong-name': -322,
                   'expired': -151, 'future': -150}
MIN_REMAINING = timedelta(minutes=30)


def validity_utc(cert):
    before = getattr(cert, 'not_valid_before_utc', None)
    after = getattr(cert, 'not_valid_after_utc', None)
    if before is None or after is None:
        before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    return before, after


def suite_usable(root, ca_path, now=None):
    """Check every case, its public certificate, and the matching private key."""
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization

    now = now or datetime.now(timezone.utc)
    folder = root / 'verification_certs'
    try:
        manifest = json.loads((folder / 'manifest.json').read_text())
        ca = x509.load_pem_x509_certificate(ca_path.read_bytes())
        ca_hash = hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()
        if manifest['trusted_ca_sha256'] != ca_hash:
            return False
        ca_before, ca_after = validity_utc(ca)
        if not (ca_before <= now and ca_after > now + MIN_REMAINING):
            return False
        alien = x509.load_pem_x509_certificate((folder / 'untrusted-ca.pem').read_bytes())
        if alien.subject == ca.subject or alien.issuer != alien.subject:
            return False
        alien.public_key().verify(alien.signature, alien.tbs_certificate_bytes,
                                  ec.ECDSA(alien.signature_hash_algorithm))
        key = serialization.load_pem_private_key((folder / 'server-key.pem').read_bytes(), None)
        key_public = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        for name in CASES:
            entry = manifest['cases'][name]
            if entry['expected_wolfssl_error'] != EXPECTED_ERRORS[name]:
                return False
            cert = x509.load_pem_x509_certificate((folder / (name + '.pem')).read_bytes())
            digest = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
            if digest != entry['certificate_sha256']:
                return False
            expected_name = ('other.stm32-lab.local' if name == 'wrong-name'
                             else 'stm32-lab.local')
            names = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            if entry['dns_name'] != expected_name or names != [expected_name]:
                return False
            issuer = alien if name == 'wrong-ca' else ca
            if cert.issuer != issuer.subject:
                return False
            issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                       ec.ECDSA(cert.signature_hash_algorithm))
            if cert.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != key_public:
                return False
            before = datetime.fromisoformat(entry['not_before_utc'])
            after = datetime.fromisoformat(entry['not_after_utc'])
            if (before, after) != validity_utc(cert):
                return False
            if name == 'expired':
                good = after <= now
            elif name == 'future':
                good = before > now + MIN_REMAINING
            else:
                good = before <= now and after > now + MIN_REMAINING
            if not good:
                return False
        return True
    except (OSError, ValueError, KeyError, TypeError, IndexError,
            InvalidSignature, x509.ExtensionNotFound):
        return False


def ensure_suite(project_root, explicit=None):
    """Keep caller-selected fixtures fixed; auto-create only for the default."""
    ca_path = project_root / 'host/certs/ca.pem'
    if explicit is not None:
        if not suite_usable(explicit, ca_path):
            raise ValueError('Selected --fixtures suite is missing, mismatched, or outside its validity window')
        return explicit, False
    candidates = [project_root / 'host']
    candidates += sorted((project_root / 'artifacts').glob('x509-*/'), reverse=True)
    for candidate in candidates[1:] + candidates[:1]:
        if suite_usable(candidate, ca_path):
            return candidate.resolve(), False
    ca_key = project_root / 'host/certs/ca-key.pem'
    if not ca_key.is_file():
        raise RuntimeError('No current X.509 suite found; local laboratory CA key is missing: ' + str(ca_key))
    output_root = project_root / 'artifacts' / (
        'x509-auto-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:6])
    output = output_root / 'verification_certs'
    command = [sys.executable, str(project_root / 'host/generate_verification_fixtures.py'),
               '--output', str(output)]
    generated = subprocess.run(command, cwd=project_root, capture_output=True, text=True)
    if generated.returncode:
        raise RuntimeError('X.509 fixture generation failed: ' + (generated.stderr or generated.stdout).strip())
    if not suite_usable(output_root, ca_path):
        raise RuntimeError('Generated X.509 fixtures did not pass validity and key checks: ' + str(output_root))
    return output_root.resolve(), True
