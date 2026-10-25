"""One owned Docker container per campaign, fresh server process per attempt."""
import subprocess


class CampaignContainer:
    def __init__(self):
        self.name = None
        self.configuration = None

    def command(self, command, name, image):
        split = command.index(image)
        configuration = command[:split]
        # Attempt names vary; mounts, environment and the immutable image must not.
        normalized = list(configuration)
        normalized[normalized.index('--name') + 1] = '<campaign>'
        configuration = (tuple(normalized), image)
        if self.name is None:
            self.name = name
            self.configuration = configuration
            launch = command[:split] + ['--detach', '--entrypoint', 'python3', image,
                                        '-c', 'import signal; signal.pause()']
            result = subprocess.run(launch, capture_output=True, text=True, timeout=20)
            if result.returncode:
                raise ValueError('Campaign container could not start: ' + result.stderr[-2000:])
            print('  Campaign Docker container started; reused for subsequent attempts.')
        elif configuration != self.configuration:
            raise ValueError('Campaign Docker mounts/image changed; refusing reuse')
        return (['docker', 'exec', self.name, 'python3',
                 '/opt/stm32-lab/docker/entrypoint.py'] + command[split+1:], self.name)

    def stop(self):
        if self.name is None:
            return
        result = subprocess.run(['docker', 'rm', '--force', self.name],
                                capture_output=True, text=True, timeout=20)
        if result.returncode and 'No such container' not in result.stderr:
            raise ValueError('Campaign container cleanup not confirmed: ' + result.stderr[-2000:])
