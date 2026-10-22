"""Keep captures in one directory while preserving older evidence paths."""
import os
from pathlib import Path


def capture_directory(artifacts):
    directory = Path(artifacts) / 'pcap'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    return directory


def index_legacy_pcaps(artifacts):
    """Add relative links for historical captures; never move or duplicate bytes."""
    artifacts = Path(artifacts)
    directory = capture_directory(artifacts)
    added = 0
    for source_root in (artifacts / 'menu', artifacts / 'mtc-network'):
        for source in sorted(source_root.glob('*/*.pcap')):
            if not source.is_file():
                continue
            destination = directory / source.name
            if destination.exists() or destination.is_symlink():
                if destination.resolve() == source.resolve():
                    link_attempt_keylog(artifacts, source.stem,
                                        artifacts / 'results' / source.stem /
                                        'attempt-0001' / 'tls-secrets.keylog')
                    continue
                destination = directory / (source.parent.name + '--' + source.name)
                if destination.exists() or destination.is_symlink():
                    if destination.resolve() == source.resolve():
                        link_attempt_keylog(artifacts, source.stem,
                                            artifacts / 'results' / source.stem /
                                            'attempt-0001' / 'tls-secrets.keylog')
                        continue
                    raise FileExistsError('PCAP index name collision: ' + str(destination))
            destination.symlink_to(os.path.relpath(source, directory))
            added += 1
            link_attempt_keylog(artifacts, source.stem,
                                artifacts / 'results' / source.stem /
                                'attempt-0001' / 'tls-secrets.keylog')
    return directory, added


def link_attempt_keylog(artifacts, attempt_id, keylog):
    """Index one private key log by the exact PCAP attempt identifier."""
    if not attempt_id or Path(attempt_id).name != attempt_id:
        raise ValueError('Invalid attempt identifier')
    keylog = Path(keylog)
    if not keylog.is_file() or keylog.stat().st_size == 0:
        return None
    directory = capture_directory(artifacts)
    destination = directory / (attempt_id + '.keylog')
    if destination.exists() or destination.is_symlink():
        if destination.resolve() != keylog.resolve():
            raise FileExistsError('TLS key log index name collision: ' + str(destination))
    else:
        destination.symlink_to(os.path.relpath(keylog, directory))
    return destination
