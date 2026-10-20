#!/usr/bin/env python3
"""Prepare local run variables without Docker, firmware builds, or board access."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sys
import uuid


def find_elf_candidates(root):
    projects = (root / 'firmware/wolfSSL_TLS13', root.parent / 'wolfSSL_TLS13')
    return sorted({path.resolve() for project in projects
                   for configuration in ('Release', 'Debug')
                   for path in (project / configuration / 'wolfSSL_TLS13.elf',)
                   if path.is_file()})


def atomic_text(path, text):
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    temporary.write_text(text)
    temporary.chmod(0o600)
    os.replace(temporary, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--elf', type=Path,
                        help='ELF you flashed; otherwise require one candidate across both projects/configurations')
    parser.add_argument('--results', type=Path,
                        help='results directory; defaults to repository artifacts/results')
    parser.add_argument('--metadata', type=Path,
                        help='optional unique metadata output for a menu invocation')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if args.elf is not None:
        elf = args.elf.expanduser().resolve()
    else:
        candidates = find_elf_candidates(root)
        if not candidates:
            parser.error('No ELF found. Build/flash in CubeIDE, then supply --elf /path/to/file.elf')
        if len(candidates) != 1:
            parser.error('Multiple ELF files found. Select the one you flashed with --elf:\n' +
                         '\n'.join(str(path) for path in candidates))
        elf = candidates[0]
    if not elf.is_file():
        parser.error('ELF file does not exist: ' + str(elf))
    before = elf.stat()
    digest = hashlib.sha256()
    with elf.open('rb') as stream:
        if stream.read(4) != b'\x7fELF':
            parser.error('Selected file is not an ELF: ' + str(elf))
        stream.seek(0)
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    after = elf.stat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        parser.error('ELF changed while hashing; finish the build and try again')
    results = (args.results.expanduser().resolve() if args.results is not None
               else root / 'artifacts/results')
    values = {'STM32_FIXTURES': str(root / 'host'),
              'STM32_RESULTS': str(results),
              'FIRMWARE_ELF': str(elf),
              'FIRMWARE_ID': 'sha256:' + digest.hexdigest()}
    image_file = root / 'artifacts/image/image-id.txt'
    if image_file.is_file():
        image_id = image_file.read_text().strip()
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
            parser.error('Invalid image identity in ' + str(image_file))
        values['IMAGE_ID'] = image_id
    results.mkdir(parents=True, exist_ok=True)
    artifacts = root / 'artifacts'
    artifacts.mkdir(exist_ok=True)
    environment = artifacts / 'run-env.sh'
    lines = ['# Generated local environment; source this file in your current shell.']
    if 'IMAGE_ID' not in values:
        lines.append('unset IMAGE_ID')
    lines += ['export ' + key + '=' + shlex.quote(value) for key, value in values.items()]
    atomic_text(environment, '\n'.join(lines) + '\n')
    metadata = {'prepared_utc': datetime.now(timezone.utc).isoformat(),
                'environment': values, 'elf_size_bytes': after.st_size,
                'elf_mtime_ns': after.st_mtime_ns, 'board_flash_verified': False,
                'docker_or_board_commands_executed': False}
    metadata_path = args.metadata or artifacts / 'run-env.json'
    atomic_text(metadata_path, json.dumps(metadata, indent=2) + '\n')
    print('Prepared: ' + str(environment))
    print('Selected ELF: ' + str(elf))
    print('Firmware ID: ' + values['FIRMWARE_ID'])
    print('This identifies the file; it does not verify the firmware on the board.')
    print('Re-run after rebuilding/flashing or selecting another firmware.')
    if 'IMAGE_ID' not in values:
        print('No saved image ID found; IMAGE_ID was not set. Complete Docker step 2 first.')
    key = root / 'host/verification_certs/server-key.pem'
    if not key.is_file():
        print('Matching laboratory server key is still missing: ' + str(key), file=sys.stderr)


if __name__ == '__main__':
    main()
