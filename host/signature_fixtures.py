"""Select a generated isolated signature bundle, preserving all baseline fixtures."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from signature_profiles import profile


def selected_fixture(args):
    selection=profile(getattr(args,'signature','P-256/SHA-256'))
    if selection.id==0 and (getattr(args,'legacy_reset',False) or
                            getattr(args,'signature_fixtures',None) is None):return None
    bundle=Path(args.signature_fixtures).expanduser().resolve()
    index=json.loads((bundle/'manifest.json').read_text())
    header=bundle/'signature_fixture_profiles.h'
    if hashlib.sha256(header.read_bytes()).hexdigest()!=index['public_header_sha256']:
        raise ValueError('Public signature provisioning header hash mismatch')
    folder=bundle/('profile-%02d'%selection.id)
    if str(folder.relative_to(bundle)) not in index['profiles']:
        raise ValueError('Signature profile has not been generated in this bundle')
    manifest=json.loads((folder/'manifest.json').read_text())
    if manifest['signature_profile']!=selection.name or manifest['signature_id']!=selection.id:
        raise ValueError('Signature fixture identity mismatch')
    now=datetime.now(timezone.utc).timestamp()
    if not manifest['valid_from']<=now<manifest['valid_until']-300:
        raise ValueError('Signature fixtures outside their validity window; prepare a new isolated bundle and reflash its public material')
    for name,digest in manifest['files'].items():
        path=folder/name
        if not path.resolve().is_relative_to(folder):raise ValueError('Unsafe signature fixture path')
        if hashlib.sha256(path.read_bytes()).hexdigest()!=digest:raise ValueError('Changed signature fixture: '+name)
    return folder,manifest,selection


def recorded_fixture_folder(record, case):
    """Recover the exact prepared path even when docker exec has no mount flags."""
    prepared=(record or {}).get('signature_preparation') or {}
    if case=='x509' and prepared.get('x509_fixture_folder'):
        return Path(prepared['x509_fixture_folder'])
    if not prepared.get('signature_bundle'):
        return None
    depth=prepared.get('x509_depth')
    command=(record or {}).get('command') or []
    if case=='x509' and depth is None and '--x509-depth' in command:
        try:depth=int(command[command.index('--x509-depth')+1])
        except (IndexError,ValueError,TypeError):raise ValueError('Invalid recorded X.509 depth')
    if case=='x509' and depth not in (None,2):
        raise ValueError('X.509 depth sidecar path is missing; refusing to assume D=2')
    if case not in ('x509','mtc-standalone','mtc-landmark','mtc-landmark-unavailable','mtc-reconnect','mtc-coverage-reconnect',
                    'mtc-landmark-expired','mtc-landmark-corrupted'):
        raise ValueError('Unknown signature fixture case')
    return (Path(prepared['signature_bundle']) if case in ('mtc-landmark-unavailable','mtc-reconnect','mtc-coverage-reconnect',
                                                           'mtc-landmark-expired','mtc-landmark-corrupted')
            else Path(prepared['signature_bundle'])/case)


def analysis_fixture(record, fixtures, case):
    """Recover pinned advanced fixtures from the saved preparation, without expiry checks."""
    if fixtures is None:
        raise ValueError('Signature fixture folder missing from host record')
    prepared = (record or {}).get('signature_preparation', {})
    folder = Path(prepared['signature_bundle']) if prepared.get('signature_bundle') else Path(fixtures).parent
    raw = (folder/'manifest.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != prepared.get('signature_manifest_sha256'):
        raise ValueError('Signature preparation manifest identity/hash missing or changed')
    manifest = json.loads(raw)
    selection = profile(prepared.get('signature'))
    if manifest.get('signature_id') != selection.id or manifest.get('signature_profile') != selection.name:
        raise ValueError('Signature profile identity mismatch')
    expected = (folder if case in ('mtc-landmark-unavailable','mtc-reconnect','mtc-coverage-reconnect',
                                   'mtc-landmark-expired','mtc-landmark-corrupted') else
                folder/('x509' if case == 'x509' else case))
    if case=='x509' and prepared.get('x509_fixture_folder'):
        expected=Path(prepared['x509_fixture_folder'])
        raw_depth=(expected/'verification_certs/manifest.json').read_bytes()
        if hashlib.sha256(raw_depth).hexdigest()!=prepared.get('x509_fixture_manifest_sha256'):
            raise ValueError('X.509 depth manifest hash mismatch')
        depth_manifest=json.loads(raw_depth)
        if depth_manifest.get('x509_depth',2)!=prepared.get('x509_depth'):
            raise ValueError('X.509 chain depth identity mismatch')
        if depth_manifest['trusted_ca_sha256']!=manifest['files']['root.der']:
            raise ValueError('X.509 depth root differs from the provisioned root')
    if Path(fixtures).resolve() != expected.resolve():
        raise ValueError('Signature fixture case mismatch')
    for name, digest in manifest['files'].items():
        path = folder/name
        if not path.resolve().is_relative_to(folder.resolve()) or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError('Changed or unsafe signature fixture: '+name)
    return manifest
