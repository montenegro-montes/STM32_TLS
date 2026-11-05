"""Keep captures in one directory while preserving older evidence paths."""
import os
from pathlib import Path
import re


def campaign_label(case, group, signature):
    modes = {'x509': 'x509', 'mtc-standalone': 'mtcStandalone',
             'mtc-landmark': 'mtcLandmark',
             'mtc-landmark-unavailable': 'mtcLandmarkUnavailable',
             'mtc-reconnect': 'mtcReconnect',
             'mtc-coverage-reconnect': 'mtcCoverageReconnect',
             'mtc-landmark-expired': 'mtcLandmarkExpired',
             'mtc-landmark-corrupted': 'mtcLandmarkCorrupted'}
    return '-'.join(re.sub(r'[^A-Za-z0-9_-]+', '-', value).strip('-')
                    for value in (modes[case], group, signature))


def campaign_name(campaign_id, label=None):
    if not isinstance(campaign_id, str) or not re.fullmatch(r'[0-9a-f]{16}', campaign_id):
        raise ValueError('Invalid campaign identifier')
    if label is not None and not re.fullmatch(r'[A-Za-z0-9_-]+', label):
        raise ValueError('Invalid campaign label')
    return 'campaign-' + campaign_id + ('-' + label if label else '')


def capture_directory(artifacts, campaign_id=None, label=None):
    directory = Path(artifacts) / 'pcap'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    if campaign_id is not None:
        if not isinstance(campaign_id, str) or not re.fullmatch(r'[0-9a-f]{16}', campaign_id):
            raise ValueError('Invalid PCAP campaign identifier')
        directory = directory / campaign_name(campaign_id, label)
        if directory.is_symlink():
            raise ValueError('PCAP campaign directory must not be a symbolic link')
        directory.mkdir(mode=0o700, exist_ok=True)
        directory.chmod(0o700)
    return directory


def campaign_attempt_id(campaign_id, index, warmups, label=None):
    """Unique attempt names with separate one-based warmup/measured numbering."""
    if (not isinstance(campaign_id, str) or not re.fullmatch(r'[0-9a-f]{16}', campaign_id) or
            type(index) is not int or type(warmups) is not int or index < 1 or warmups < 0):
        raise ValueError('Invalid campaign attempt parameters')
    phase = 'warmup' if index <= warmups else 'measured'
    number = index if phase == 'warmup' else index - warmups
    return f'{campaign_name(campaign_id, label)}-{phase}-{number:04d}'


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


def link_attempt_keylog(artifacts, attempt_id, keylog, campaign_id=None, label=None):
    """Index one private key log by the exact PCAP attempt identifier."""
    if not attempt_id or Path(attempt_id).name != attempt_id:
        raise ValueError('Invalid attempt identifier')
    keylog = Path(keylog)
    if not keylog.is_file() or keylog.stat().st_size == 0:
        return None
    directory = capture_directory(artifacts, campaign_id, label)
    destination = directory / (attempt_id + '.keylog')
    if destination.exists() or destination.is_symlink():
        if destination.resolve() != keylog.resolve():
            raise FileExistsError('TLS key log index name collision: ' + str(destination))
    else:
        destination.symlink_to(os.path.relpath(keylog, directory))
    return destination
