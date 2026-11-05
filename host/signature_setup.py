"""Explicit local credential preparation using the existing signature generator."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shlex
import sys
import uuid

from signature_fixtures import selected_fixture
from signature_profiles import PROFILES, profile
from credential_container import probe_container, generate_container
from prepare_run import atomic_text


def install_public_header(args, root):
    """Install only verified public bytes, retaining any earlier public header."""
    bundle = args.signature_fixtures
    raw = (bundle/'signature_fixture_profiles.h').read_bytes()
    manifest = json.loads((bundle/'manifest.json').read_text())
    if hashlib.sha256(raw).hexdigest() != manifest['public_header_sha256']:
        raise ValueError('Public signature header hash mismatch; firmware source unchanged')
    target = root/'firmware/wolfSSL_TLS13/mtc_core/signature_fixture_profiles.h'
    if target.is_symlink():
        raise ValueError('Public firmware header must not be a symbolic link')
    if target.is_file():
        previous = target.read_bytes()
        if previous == raw:
            print('  Firmware public header already matches the selected credentials.')
            return False
        backup = root/'backups'/('signature-public-header-'+uuid.uuid4().hex+'.h')
        if backup.parent.is_symlink():
            raise ValueError('Public-header backup directory must not be a symbolic link')
        backup.parent.mkdir(parents=True,exist_ok=True)
        with backup.open('xb') as output:
            output.write(previous)
        print('  Previous public header preserved: '+str(backup))
    target.parent.mkdir(parents=True,exist_ok=True)
    atomic_text(target, raw.decode('utf-8'))
    print('  Firmware public header installed automatically: '+str(target))
    print('  Build and flash only if the selected ELF does not already contain this public material.')
    return True


def restore_bundle(args, root):
    if (root/'artifacts').is_symlink() or (root/'artifacts/signature-provisioning.json').is_symlink():
        raise ValueError('Artifacts and signature provisioning pointer must not be symbolic links')
    if args.signature_fixtures is not None:
        args.signature_fixtures = args.signature_fixtures.expanduser().resolve()
        return
    pointer = root/'artifacts/signature-provisioning.json'
    args.signature_fixtures = root/'artifacts/signature-fixtures'
    if pointer.is_file():
        try:
            bundle = Path(json.loads(pointer.read_text())['bundle'])
            if bundle.is_absolute() and (bundle/'manifest.json').is_file():
                args.signature_fixtures = bundle
        except (OSError, ValueError, KeyError, TypeError):
            pass


def encoder_checkout(args, root):
    candidates = ([args.mt_source] if args.mt_source else
                  [root.parent/'MT', Path.home()/'Desktop/MT'])
    for candidate in candidates:
        candidate = Path(candidate).expanduser().resolve()
        if (candidate/'src/mtc/core.py').is_file():
            return candidate
    raise ValueError('MT encoder not found. Restart with --mt-source /path/to/MT')


def local_credentials(args):
    selected = selected_fixture(args)
    if selected is not None:
        folder, _, _ = selected
        for name in ('root-key.pem','ca-key.pem','cosigner-key.pem','server-key.pem',
                     'x509/verification_certs/server-key.pem','mtc-standalone/server-key.pem',
                     'mtc-landmark/server-key.pem'):
            key = folder/name
            if not key.is_file() or not key.stat().st_size:
                raise ValueError('Required local private key is missing or empty: '+str(key))
    return selected


def build_instructions(args, root):
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
    output = root/'artifacts'/('signature-build-'+stamp)
    command = [sys.executable, str(root/'host/build_firmware.py'), '--output', str(output),
               '--signature-fixtures', str(args.signature_fixtures)]
    print('  Public header: '+str(args.signature_fixtures/'signature_fixture_profiles.h'))
    print('  Public header installed automatically; private keys remain in the bundle.')
    print('  Build manually, then flash the resulting ELF once:')
    print('  '+shlex.join(command))
    print('  Alternatively refresh/build in CubeIDE and use its Release ELF below.')
    print('  After flashing, select that ELF when starting the menu:')
    print('  '+shlex.join([str(root/'bin/stm32-measure'), '--elf',
                          str(output/'Release/wolfSSL_TLS13.elf'), '--image', 'mt-tls-lab:local']))
    print('  No firmware was built or flashed by credential preparation.')


def remember_bundle(args, root, toolchain):
    pointer = root/'artifacts/signature-provisioning.json'
    if pointer.is_symlink():
        raise ValueError('Signature provisioning pointer must not be a symbolic link')
    pointer.parent.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((args.signature_fixtures/'manifest.json').read_text())
    atomic_text(pointer,json.dumps(dict(schema=1,bundle=str(args.signature_fixtures),
                public_header_sha256=manifest['public_header_sha256'],
                credential_check_container=toolchain),indent=2)+'\n')


def prepare_x509_depths(args, root, requested):
    """Complete all X.509 depths before device setup, keeping profile keys."""
    from x509_depths import ensure_depth
    original=args.signature
    try:
        for item in requested:
            args.signature=item.name
            folder,_,_=selected_fixture(args)
            print('  Preparing/reusing X.509 D=2/3/4: '+item.name)
            for depth in (2,3,4):ensure_depth(args,root,folder,depth)
    finally:
        args.signature=original


def prepare_credentials(args, root, scope='all'):
    """Reuse a valid bundle, otherwise create a fresh one without replacing keys."""
    requested = (PROFILES if scope in ('all','all-a2') else
                 [p for p in PROFILES if p.name.startswith('ML-DSA-')]
                 if scope in ('ml-dsa','ml-dsa-a2') else [profile(args.signature)])
    toolchain = probe_container(args, scope, args.signature)
    original = args.signature
    reusable = True
    try:
        if scope == 'all-a2' and json.loads((args.signature_fixtures/'manifest.json').read_text()).get('fixture_variant') != 'all-with-ml-dsa-a2':
            raise ValueError('Existing bundle is not the combined full/A2 fixture')
        for item in requested:
            args.signature = item.name
            selected = local_credentials(args)
            if scope in ('ml-dsa','ml-dsa-a2','all-a2') and item.name.startswith('ML-DSA-') and (
                    selected[1].get('server_pair_checkpoint_range') != 'exact' or
                    'trust.bin' not in selected[1].get('files', {})):
                raise ValueError('Existing ML-DSA bundle lacks a matching Landmark checkpoint')
            if scope in ('ml-dsa-a2','all-a2') and item.name.startswith('ML-DSA-') and (
                    selected[1].get('fixture_variant') != 'two-leaf-a2' or
                    not selected[1].get('a2_landmark_certificate_sha256') or
                    selected[1].get('source_checkpoint_tree_size') != 2):
                raise ValueError('Existing ML-DSA bundle lacks two-leaf A2 coverage fixtures')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        reusable = False
        manifest_path = args.signature_fixtures/'manifest.json'
        if (isinstance(exc, FileNotFoundError) and exc.filename is not None and
                Path(exc.filename) == manifest_path):
            print('  No existing credential manifest found; generating a new isolated bundle.')
        else:
            print('  Existing credentials could not be reused: '+str(exc))
    finally:
        args.signature = original
    if reusable:
        print('  Existing credentials verified and reused: '+str(args.signature_fixtures))
        # An installation failure is not a reason to rotate otherwise valid keys.
        install_public_header(args, root)
        remember_bundle(args, root, toolchain)
        if scope!='ml-dsa-a2':prepare_x509_depths(args, root, requested)
        return False
    source = encoder_checkout(args, root)
    destination = args.signature_fixtures
    if destination.exists() or destination.is_symlink():
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:6]
        destination = destination.with_name(destination.name+'-'+stamp)
    print('  Generating credentials inside Docker; output remains in the local private bundle.')
    completed = generate_container(args, source, destination, scope, original)
    if completed.returncode:
        raise ValueError('Credential generation failed; partial output preserved at '+str(destination)+
                         '. Check OpenSSL support. Menu g can prepare only the selected signature.')
    previous = args.signature_fixtures
    args.signature_fixtures = destination
    try:
        if scope == 'all-a2' and json.loads((destination/'manifest.json').read_text()).get('fixture_variant') != 'all-with-ml-dsa-a2':
            raise ValueError('Generated bundle is not the combined full/A2 fixture')
        for item in requested:
            args.signature = item.name
            selected = local_credentials(args)
            if scope in ('ml-dsa','ml-dsa-a2','all-a2') and item.name.startswith('ML-DSA-') and (
                    selected[1].get('server_pair_checkpoint_range') != 'exact' or
                    'trust.bin' not in selected[1].get('files', {})):
                raise ValueError('Generated ML-DSA bundle lacks a matching Landmark checkpoint')
            if scope in ('ml-dsa-a2','all-a2') and item.name.startswith('ML-DSA-') and (
                    selected[1].get('fixture_variant') != 'two-leaf-a2' or
                    not selected[1].get('a2_landmark_certificate_sha256') or
                    selected[1].get('source_checkpoint_tree_size') != 2):
                raise ValueError('Generated ML-DSA bundle lacks two-leaf A2 coverage fixtures')
    except (OSError, ValueError, KeyError, TypeError):
        args.signature_fixtures = previous
        raise
    finally:
        args.signature = original
    install_public_header(args, root)
    remember_bundle(args, root, toolchain)
    if scope!='ml-dsa-a2':prepare_x509_depths(args, root, requested)
    print('  Credentials ready: '+str(destination))
    build_instructions(args, root)
    return True


def require_firmware_material(args):
    """Check selected ELF contents; this does not prove what is on the board."""
    selected = selected_fixture(args)
    if selected is None:
        return
    folder, manifest, _ = selected
    image = args.elf.read_bytes()
    if any((folder/name).read_bytes() not in image for name in
           ('root.der', 'ca.der', 'authority.mca2', 'trusted-subtrees.mts1')):
        raise ValueError('Selected ELF does not contain this credential bundle. Build and flash its public material, then use --elf with that ELF')
    if manifest.get('fixture_variant')=='two-leaf-a2':
        pin=manifest.get('a2_landmark_certificate_sha256')
        if not isinstance(pin,str) or len(pin)!=64 or bytes.fromhex(pin) not in image:
            raise ValueError('Selected ELF does not contain the A2 certificate pin; rebuild and flash its public material')
