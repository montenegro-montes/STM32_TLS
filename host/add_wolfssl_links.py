#!/usr/bin/env python3
"""Add only missing TLS library symlinks; never overwrite existing files.
Does not compile, change configuration or modify the wolfSSL source tree.
"""
import argparse
import os
from pathlib import Path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--project', type=Path,
                    default=Path(__file__).resolve().parents[1] / 'firmware/wolfSSL_TLS13')
    ap.add_argument('--wolfssl', type=Path,
                    default=Path(__file__).resolve().parents[1] / 'third_party/wolfssl')
    args = ap.parse_args()
    project = args.project.resolve()
    wolfssl = args.wolfssl.resolve()
    dest = project / 'wolfcrypt_port'
    if not dest.is_dir(): ap.error(f'Existing source folder missing: {dest}')
    paths = [('src', name) for name in
             ('ssl.c', 'internal.c', 'keys.c', 'wolfio.c', 'tls.c', 'tls13.c')]
    paths += [('wolfcrypt/src', name) for name in
              ('wc_encrypt.c', 'signature.c', 'error.c')]
    pending = []
    # Preflight all links before changing anything.
    for folder, name in paths:
        source = wolfssl / folder / name
        target = dest / name
        if not source.is_file(): ap.error(f'Source missing: {source}')
        if target.exists() or target.is_symlink():
            if target.resolve() != source.resolve():
                ap.error(f'Existing different file/link: {target}; review manually')
            print('KEEP', target)
        else:
            pending.append((target, source))
    for target, source in pending:
        target.symlink_to(os.path.relpath(source, target.parent))
        print('LINK', target, '->', source)
    print('Refresh in CubeIDE. No compilation was run.')


if __name__ == '__main__':
    main()
