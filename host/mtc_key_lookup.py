"""Find a pinned laboratory MTC key by public identity without copying it."""
import hashlib
from pathlib import Path
import re
import shutil
import subprocess


def checked_public_key(key_path, openssl, expected):
    executable = shutil.which(openssl)
    if executable is None:
        raise ValueError('Requested OpenSSL executable is unavailable; no installation attempted')
    # Capture only the public SPKI. Never print or copy private key bytes.
    result = subprocess.run(
        [executable, 'pkey', '-in', str(key_path), '-passin', 'pass:',
         '-pubout', '-outform', 'DER'],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=15)
    if result.returncode or not result.stdout or len(result.stdout) > 8192:
        raise ValueError('Cannot export public key; supply the matching unencrypted laboratory key')
    public_hash = hashlib.sha256(result.stdout).hexdigest()
    if public_hash != expected:
        raise ValueError('Server key does not match the selected public MTC certificate')
    version = subprocess.run([executable, 'version'], capture_output=True,
                             text=True, timeout=10)
    if version.returncode:
        raise ValueError('Cannot record OpenSSL version')
    return public_hash, version.stdout.strip()


def find_matching_source_key(manifest, openssl='openssl'):
    """Check the one key path belonging to the fixture's source snapshot."""
    snapshot = manifest.get('source_snapshot')
    expected = manifest.get('server_spki_sha256')
    if not isinstance(snapshot, str) or not re.fullmatch(r'[A-Za-z0-9._-]+', snapshot):
        return None
    if not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{64}', expected):
        return None
    key = (Path.home() / 'Desktop/MT/artifacts/mtc' / snapshot /
           'population/ecdsa-p256/0.key')
    if not key.is_file():
        return None
    try:
        checked_public_key(key, openssl, expected)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return key.resolve()
