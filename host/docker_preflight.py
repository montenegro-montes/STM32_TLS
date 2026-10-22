"""Read-only Docker daemon and local image preflight for network campaigns."""
import re
import shutil
import subprocess


def require_local_image(image):
    if not image:
        raise ValueError('Select a Docker image with --image')
    if shutil.which('docker') is None:
        raise ValueError('Docker CLI is unavailable')
    try:
        daemon = subprocess.run(['docker', 'info', '--format', '{{.ServerVersion}}'],
                                capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError('Docker daemon is unavailable') from exc
    if daemon.returncode or not daemon.stdout.strip():
        raise ValueError('Docker daemon is unavailable; start Docker Desktop')
    try:
        inspected = subprocess.run(
            ['docker', 'image', 'inspect', '--format', '{{.Id}}', image],
            capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError('Could not inspect the required local Docker image') from exc
    identity = inspected.stdout.strip()
    if inspected.returncode:
        raise ValueError('Required local Docker image is unavailable: ' + image)
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', identity):
        raise ValueError('Docker returned an invalid image identity for ' + image)
    return identity
