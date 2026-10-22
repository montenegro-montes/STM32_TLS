"""Remove only this laboratory's generated artifacts after an explicit menu choice."""
from pathlib import Path
import shutil


LOCK_NAME = 'scenario-menu.lock'


def artifact_entries(artifacts):
    artifacts = Path(artifacts)
    if artifacts.is_symlink() or not artifacts.is_dir():
        raise ValueError('Artifact root must be an existing directory, not a symlink')
    return tuple(sorted(path.name for path in artifacts.iterdir()
                        if path.name != LOCK_NAME))


def clear_artifacts(artifacts, expected_entries):
    """The caller must hold scenario-menu.lock and stop the bridge first."""
    artifacts = Path(artifacts)
    if artifact_entries(artifacts) != tuple(expected_entries):
        raise ValueError('Artifact contents changed since confirmation; nothing was removed')
    for name in expected_entries:
        path = artifacts / name
        if path.is_symlink():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
