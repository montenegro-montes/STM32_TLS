"""Lossless host observations. Timestamps are host API boundaries, not wire time."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import threading
import time


def stamp():
    return {'utc_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns()}


class EvidenceWriteError(RuntimeError):
    pass


def recording(method):
    def checked(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except OSError as exc:
            raise EvidenceWriteError('Evidence write failed: '+str(exc)) from exc
    return checked


class Evidence:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.index = (self.directory / 'events.jsonl').open('x')
        self.streams = {}
        self.sequence = 0
        self.closed = False
        self.record('capture_start', **stamp(), schema=1,
                    clock='host time.time_ns / time.monotonic_ns',
                    timing_boundary='host API observations; no UART bit timestamps',
                    platform=platform.platform())

    @recording
    def record(self, event, **fields):
        self.sequence += 1
        self.index.write(json.dumps(dict(sequence=self.sequence, event=event, **fields)) + '\n')
        self.index.flush()

    @recording
    def data(self, stream, data, begin, end, **fields):
        if not data:
            return
        if stream not in self.streams:
            self.streams[stream] = (self.directory / (stream + '.bin')).open('xb')
        output = self.streams[stream]
        offset = output.tell()
        output.write(data)
        output.flush()
        self.record('bytes', stream=stream, offset=offset, length=len(data),
                    begin=begin, end=end,
                    host_call_duration_ns=end['monotonic_ns']-begin['monotonic_ns'], **fields)

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.record('capture_end', **stamp())
        for output in self.streams.values():
            output.close()
        self.index.close()
        files = {}
        for path in sorted(self.directory.iterdir()):
            if path.is_file():
                digest = hashlib.sha256()
                with path.open('rb') as source:
                    for block in iter(lambda: source.read(1024*1024), b''):
                        digest.update(block)
                files[path.name] = {'size': path.stat().st_size, 'sha256': digest.hexdigest()}
        (self.directory / 'manifest.json').write_text(json.dumps({'schema': 1, 'files': files}, indent=2)+'\n')


def snapshot_attempt(source, destination, attempt_id):
    """Freeze flushed attempt records while the campaign bridge keeps recording.

    Byte offsets are rebased into independent streams. The source manifest is
    intentionally unnecessary: the live bridge owns and finalizes it later.
    """
    source = Path(source)
    raw = (source / 'events.jsonl').read_bytes()
    # A concurrent append may expose an incomplete final line; never parse it.
    lines = raw[:raw.rfind(b'\n') + 1].splitlines()
    records = [json.loads(line) for line in lines]
    snapshot = Evidence(destination)
    try:
        snapshot.record('attempt_snapshot', attempt_id=attempt_id, source=str(source),
                        source_finalized=False, **stamp())
        for record in records:
            if record.get('attempt_id') != attempt_id:
                continue
            fields = {k: v for k, v in record.items() if k not in ('sequence', 'event')}
            if record['event'] == 'bytes':
                stream, offset, length = fields['stream'], fields['offset'], fields['length']
                if stream not in ('uart_rx', 'uart_tx', 'uart_tx_requested', 'tcp_rx', 'tcp_tx'):
                    raise ValueError('Unknown evidence stream')
                with (source / (stream + '.bin')).open('rb') as handle:
                    handle.seek(offset)
                    data = handle.read(length)
                if len(data) != length:
                    raise ValueError('Incomplete evidence byte range')
                for key in ('stream', 'offset', 'length', 'begin', 'end', 'host_call_duration_ns'):
                    fields.pop(key, None)
                snapshot.data(stream, data, record['begin'], record['end'], **fields)
            else:
                snapshot.record(record['event'], **fields)
    finally:
        snapshot.close()
    return Path(destination)


class PacketCapture:
    """One owned tcpdump, loopback/4443 only. Never invokes sudo or changes BPF ACLs."""
    def __init__(self, directory, attempt_id):
        self.path = Path(directory) / (attempt_id + '.pcap')
        self.log_path = Path(directory) / (attempt_id + '-tcpdump.log')
        self.process = self.reader = None
        self.ready = threading.Event()
        self.status = {'path': str(self.path), 'log': str(self.log_path),
                       'ready': False, 'complete': False, 'exit_code': None}

    def start(self):
        executable = shutil.which('tcpdump')
        if not executable:
            raise OSError('tcpdump is unavailable; install/configure capture before retrying')
        if not shutil.which('tshark'):
            raise OSError('tshark is unavailable; TCP payload audit requires Wireshark CLI')
        interface = 'lo0' if platform.system() == 'Darwin' else 'lo'
        command = [executable, '-i', interface, '-n', '-s', '0', '-U',
                   '-w', str(self.path), 'tcp port 4443 and host 127.0.0.1']
        self.status.update(command=command, started=stamp(),
                           boundary='host loopback TCP; excludes physical UART',
                           timestamp_precision='pcap microseconds; host capture clock')
        self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                        text=True, errors='replace', start_new_session=True,
                                        env={**os.environ, 'LC_ALL': 'C'})
        def read():
            with self.log_path.open('x') as output:
                for line in self.process.stderr:
                    output.write(line); output.flush()
                    if 'listening on ' in line:
                        self.ready.set()
            self.process.stderr.close()
        self.reader = threading.Thread(target=read, daemon=True)
        self.reader.start()
        deadline = time.monotonic()+5
        while time.monotonic() < deadline:
            if self.ready.wait(0.05):
                if self.process.poll() is None:
                    self.status['ready'] = True
                    return
            if self.process.poll() is not None:
                break
        raise OSError('PCAP not ready: inspect '+str(self.log_path)+
                      '. Configure tcpdump/BPF access separately; the launcher never runs sudo.')

    def check(self):
        if self.process is None or self.process.poll() is not None:
            raise OSError('Packet capture stopped before the attempt ended')

    def stop(self):
        forced = False
        if self.process is not None:
            if self.process.poll() is None:
                self.process.send_signal(signal.SIGINT)
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    forced = True
                    self.process.kill(); self.process.wait(timeout=3)
            self.status['exit_code'] = self.process.returncode
        if self.reader is not None:
            self.reader.join(timeout=3)
        self.status.update(finished=stamp(), forced_stop=forced)
        header_ok = False
        if self.path.is_file():
            with self.path.open('rb') as source:
                header = source.read(24)
                header_ok = len(header)==24 and header[:4] in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4')
                digest = hashlib.sha256(); digest.update(header)
                for block in iter(lambda: source.read(1024*1024), b''):
                    digest.update(block)
            self.status.update(size=self.path.stat().st_size, sha256=digest.hexdigest())
        # tcpdump reports packet drops on stderr. Absence of a summary is not zero drops.
        drops = None
        if self.log_path.is_file():
            import re
            match = re.search(r'(?m)^(\d+) packets dropped by kernel', self.log_path.read_text())
            if match: drops = int(match.group(1))
        self.status['kernel_dropped_packets'] = drops
        self.status['complete'] = bool(self.status['ready'] and not forced and
            self.status['exit_code']==0 and header_ok and drops==0 and
            self.reader is not None and not self.reader.is_alive())
        return dict(self.status)
