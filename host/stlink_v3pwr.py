"""STLINK-V3PWR API-1 ASCII capture with optional confirmed VOUT activation.

Raw input is authoritative. Sample time is record index / configured frequency;
host timestamps do not locate TLS boundaries on the instrument clock.
"""
import csv
from decimal import Decimal
import hashlib
import json
import math
import re
import threading
import time


def clean_line(raw):
    text = raw.decode('ascii').strip()
    while text.startswith('stlp >'):
        text = text[6:].strip()
    return text


def engineering_value(text):
    text = text.strip()
    match = re.fullmatch(r'(\d+)([+-]\d{1,2})', text)
    if match:
        value = float(Decimal(match[1]).scaleb(int(match[2])))
    else:
        match = re.fullmatch(r'(\d+(?:\.\d+)?)([numkM]?)', text)
        if not match:
            raise ValueError('Unsupported instrument number: ' + text)
        value = float(Decimal(match[1]).scaleb({'': 0, 'n': -9, 'u': -6,
                                               'm': -3, 'k': 3, 'M': 6}[match[2]]))
    if not math.isfinite(value):
        raise ValueError('Non-finite instrument number')
    return value


class AsciiSamples:
    """Decode API-1 current records without filling holes or inventing markers."""
    def __init__(self, rate, voltage, writer):
        self.rate, self.voltage, self.writer = rate, voltage, writer
        self.next_id = self.count = self.missing = 0
        self.ended = self.summary = self.summary_done = False

    def feed(self, line):
        if not line:
            return False
        if self.summary:
            if line == 'summary end':
                self.summary = False
                self.summary_done = True
            return False
        if line == 'summary beg':
            self.summary = True
            return False
        if line == 'end':
            self.ended = True
            return False
        record_marker = re.fullmatch(r'RecID(?:\s+|:\s*)(\d+)(?: after Calib)?', line)
        if record_marker:
            value = int(record_marker.group(1))
            if value < self.next_id or value > 0xffffffff:
                raise ValueError('Instrument record ID moved backwards')
            self.missing += value - self.next_id
            self.next_id = value
            return False
        if line.startswith('ack '):
            if not re.fullmatch(r'ack (?:start|stop)\s*:?.*', line):
                raise ValueError('Unexpected acquisition acknowledgement: ' + line)
            return False
        if line == 'pwr on':
            return False
        if line.startswith(('err', 'error', 'pwr off')):
            raise ValueError('Instrument reported: ' + line)
        if self.ended:
            raise ValueError('Sample received after end')
        # API-1 emits this notification after its calibration record marker.
        # The RecID jump retains missing samples; the warning is not a sample.
        if line == 'warning: An automatic calibration has been done':
            return False
        current = engineering_value(line)
        self.writer.writerow((self.next_id, format(self.next_id / self.rate, '.12g'),
                              format(current, '.12g'), self.voltage))
        self.next_id += 1
        self.count += 1
        return True


class STLinkCapture:
    def __init__(self, directory, port, rate=20000, trigger_mode='software'):
        if rate not in (1000, 2000, 5000, 10000, 20000):
            raise ValueError('ASCII capture rate must be 1000, 2000, 5000, 10000 or 20000 Hz')
        self.directory, self.port, self.rate = directory, port, rate
        if trigger_mode not in ('software', 'hardware'):
            raise ValueError('Unknown trigger mode')
        self.trigger_mode = trigger_mode
        self.serial = self.raw = self.commands = self.csv_file = None
        self.worker = None
        self.rx_buffer = b''
        self.error = None
        self.halt = threading.Event()
        self.first = threading.Event()
        self.armed = threading.Event()
        self.decoder = None
        self.start_requested = False
        self.prepared = False
        self.closed = False
        self.info = dict(backend='stlink-v3pwr-api1-ascii', port=port, sample_rate_hz=rate,
                         trigger_mode=trigger_mode, storage_directory=directory.name,
                         target_energy_j=None, tls_window_aligned=False,
                         voltage_kind='configured reference, not sampled voltage',
                         acquisition_started=False, complete=False,
                         scope='Whole acquisition around TLS; instrument clock is not aligned to TLS')

    def software_fallback(self, reason):
        """Preserve an unsuccessful hardware probe and start a separate software capture."""
        if not self.start_requested:
            self.trigger_mode = 'software'
            self.info.update(trigger_mode='software', sync_fallback_reason=reason)
            return self
        self.stop()
        replacement = STLinkCapture(self.directory.parent / (self.directory.name + '-software-fallback'),
                                   self.port, self.rate)
        replacement.info.update(sync_fallback_reason=reason,
                                discarded_hardware_probe_directory=str(self.directory))
        replacement.prepare()
        return replacement

    def _send(self, command):
        self.commands.write(json.dumps(dict(command=command, monotonic_ns=time.monotonic_ns())) + '\n')
        self.commands.flush()
        self.serial.write((command + '\r\n').encode('ascii'))
        self.serial.flush()

    def _line(self):
        deadline = time.monotonic() + 0.2
        while True:
            end = self.rx_buffer.find(b'\n')
            if end >= 0:
                if end > 8192:
                    raise ValueError('Instrument line exceeds limit')
                line, self.rx_buffer = self.rx_buffer[:end + 1], self.rx_buffer[end + 1:]
                return line
            if len(self.rx_buffer) > 8192:
                raise ValueError('Instrument line exceeds limit')
            if time.monotonic() >= deadline:
                return b''
            # Drain USB in chunks rather than making one system call per byte.
            raw = self.serial.read(min(65536, max(1, self.serial.in_waiting)))
            if raw:
                self.raw.write(raw)
                self.rx_buffer += raw

    def _command(self, command, expected=None):
        self._send(command)
        expected = expected or command.split()[0]
        deadline = time.monotonic() + 4
        pending = b''
        while time.monotonic() < deadline:
            pending += self._line()
            if len(pending) > 8192:
                raise ValueError('Instrument response exceeds line limit')
            if not pending.endswith(b'\n'):
                continue
            line = clean_line(pending)
            pending = b''
            if not line or line == command:
                continue
            if line.startswith(('err', 'error')):
                raise ValueError('Instrument rejected command: ' + line)
            if re.match(r'^ack ' + re.escape(expected) + r'(?:\s|:|$)', line):
                return line
            raise ValueError('Unexpected instrument reply: ' + line)
        raise ValueError('Instrument command timed out: ' + command)

    def _query(self, command, label):
        reply = self._command(command)
        value = reply.removeprefix('ack ').removeprefix(label).lstrip(' :').strip()
        # API metadata can carry the query result on the following line.
        if value and value.split()[-1] not in ('vout', 'get'):
            return value.split()[-1]
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            raw = self._line()
            if not raw:
                continue
            line = clean_line(raw)
            if not line:
                continue
            if line.startswith(label + ' '):
                return line[len(label):].strip()
            raise ValueError('Unexpected instrument query result: ' + line)
        raise ValueError('Missing instrument query result: ' + command)

    def prepare(self, confirm_power_on=None, require_power=True):
        """Verify identity and supply before waiting for any target announcement."""
        if self.prepared:
            return self.info
        import serial
        self.directory.mkdir(mode=0o700, exist_ok=False)
        try:
            self.raw = (self.directory / 'serial.raw').open('xb')
            self.commands = (self.directory / 'commands.jsonl').open('x')
            self.csv_file = (self.directory / 'current.csv').open('x', newline='')
            writer = csv.writer(self.csv_file)
            writer.writerow(('record_id', 'time_s', 'current_a', 'voltage_reference_v'))
            # Select the PWR VCP explicitly; never probe the board UART.
            self.serial = serial.Serial(self.port, 115200, timeout=0.1,
                                        write_timeout=2, exclusive=True)
            self.info['identity'] = self._command('whoami', 'STLINK-V3PWR')
            self.info['firmware'] = self._command('version')
            api = self._command('apiver')
            if not re.fullmatch(r'ack apiver\s*:?\s*1', api):
                raise ValueError('Only STLINK-V3PWR API version 1 is supported')
            self._command('htc')
            power = self._query('pwr vout get', 'pwr')
            state = power.split()[-1]
            self.info['vout_state_before_run'] = state
            self.info['vout_enabled_by_runner'] = False
            if state not in ('on', 'off'):
                raise ValueError('Unexpected VOUT power state: ' + state)
            voltage_reply = self._query('volt vout get', 'volt')
            voltage = engineering_value(voltage_reply.split()[-1])
            if not 1.6 <= voltage <= 3.6:
                raise ValueError('Unexpected VOUT reference voltage')
            self.info['voltage_reference_v'] = voltage
            if state == 'off' and require_power:
                confirmed = confirm_power_on is not None and confirm_power_on(voltage) is True
                self.info['vout_enable_confirmed_by_operator'] = confirmed
                if not confirmed:
                    raise ValueError('VOUT is OFF; activation was not confirmed. No TLS attempt started')
                # Restrict the command to VOUT; never enable AUX implicitly.
                self.info['vout_enable_requested_monotonic_ns'] = time.monotonic_ns()
                self._command('pwr vout on')
                state = self._query('pwr vout get', 'pwr').split()[-1]
                if state != 'on':
                    raise ValueError('VOUT did not report ON after activation')
                self.info['vout_enabled_by_runner'] = True
            self.info['vout_state_after_prepare'] = state
            self.decoder = AsciiSamples(self.rate, voltage, writer)
            self.prepared = True
            self.info['supply_checked_monotonic_ns'] = time.monotonic_ns()
            return self.info
        except BaseException as exc:
            self.error = self.error or str(exc) or type(exc).__name__
            self.stop()
            raise

    def power_off_vout(self):
        """Explicit idle-only control operation; never start acquisition or alter AUX."""
        if self.closed or self.start_requested:
            raise ValueError('VOUT control requires a fresh idle instrument session')
        self.info['operation'] = 'vout-power-off'
        try:
            self.prepare(require_power=False)
            state = self._query('pwr vout get', 'pwr').split()[-1]
            if state not in ('on', 'off'):
                raise ValueError('Unexpected VOUT power state: ' + state)
            self.info['vout_state_before_power_off'] = state
            self.info['vout_off_command_sent'] = False
            if state == 'on':
                self.info['vout_off_requested_monotonic_ns'] = time.monotonic_ns()
                self.info['vout_off_command_sent'] = True
                self._command('pwr vout off')
            state = self._query('pwr vout get', 'pwr').split()[-1]
            self.info['vout_state_after_power_off'] = state
            if state != 'off':
                raise ValueError('VOUT did not report OFF; power-off is not confirmed')
            return self.info
        except BaseException as exc:
            self.error = self.error or str(exc) or type(exc).__name__
            raise

    def reset_target(self):
        """Power-cycle the target once while idle, without changing voltage settings."""
        if self.closed or self.start_requested or not self.prepared:
            raise ValueError('Target reset requires a prepared idle meter before acquisition')
        reset = dict(command='targrst 100m', duration_s=0.1, supply_restored=False)
        self.info['target_reset'] = reset
        try:
            if self._query('pwr vout get', 'pwr').split()[-1] != 'on':
                raise ValueError('VOUT must be ON before the automatic target reset')
            reset['requested_monotonic_ns'] = time.monotonic_ns()
            reset['reply'] = self._command('targrst 100m')
            # The ACK can precede completion of the supply pulse.
            remaining = 0.1 - (time.monotonic_ns() - reset['requested_monotonic_ns']) / 1e9
            if remaining > 0:
                time.sleep(remaining)
            if self._query('pwr vout get', 'pwr').split()[-1] != 'on':
                raise ValueError('VOUT was not restored after targrst')
            voltage = engineering_value(self._query('volt vout get', 'volt').split()[-1])
            if voltage != self.info['voltage_reference_v']:
                raise ValueError('VOUT reference changed during the automatic reset')
            reset.update(supply_restored=True, completed_monotonic_ns=time.monotonic_ns())
            return reset
        except BaseException as exc:
            reset['error'] = str(exc) or type(exc).__name__
            raise

    def start(self):
        if self.closed:
            raise ValueError('Meter capture is already closed')
        if not self.prepared:
            self.prepare()
        try:
            power = self._query('pwr vout get', 'pwr')
            if power.split()[-1] != 'on':
                raise ValueError('VOUT is OFF before capture; no TLS selection was sent')
            voltage = engineering_value(self._query('volt vout get', 'volt').split()[-1])
            if voltage != self.info['voltage_reference_v']:
                raise ValueError('VOUT reference changed after preparation; start a new attempt')
            # Preserve target power. Do not send hrc, pwr, targrst or calibration.
            for command in ('pwrend on', 'freq 1000', 'format ascii_dec',
                            'freq ' + str(self.rate), 'output current',
                            'acqtime inf', 'trigsrc ' + ('hw' if self.trigger_mode == 'hardware' else 'sw'),
                            'trigdelay 0'):
                self._command(command)
            self.start_requested = True
            self.info['start_command_monotonic_ns'] = time.monotonic_ns()
            self._send('start')
            self.worker = threading.Thread(target=self._receive, daemon=True)
            self.worker.start()
            if self.trigger_mode == 'hardware':
                if not self.armed.wait(5):
                    raise ValueError('Instrument did not acknowledge hardware arming')
            elif not self.first.wait(5):
                raise ValueError('No current samples received within 5 seconds')
            self.check()
            if self.trigger_mode == 'software':
                self.info['acquisition_started'] = True
        except BaseException as exc:
            self.error = self.error or str(exc) or type(exc).__name__
            self.stop()
            raise

    def _receive(self):
        pending = b''
        end_seen_at = None
        try:
            while not self.halt.is_set():
                pending += self._line()
                if end_seen_at is not None and time.monotonic() - end_seen_at > 2:
                    break
                if len(pending) > 8192:
                    raise ValueError('Acquisition line exceeds limit')
                if not pending.endswith(b'\n'):
                    continue
                line = clean_line(pending)
                pending = b''
                if re.fullmatch(r'ack start\s*:?.*', line):
                    self.info['armed_ack_received_monotonic_ns'] = time.monotonic_ns()
                    self.armed.set()
                if self.decoder.feed(line):
                    if not self.first.is_set():
                        self.info['first_sample_received_monotonic_ns'] = time.monotonic_ns()
                    self.first.set()
                    self.info['acquisition_started'] = True
                if self.decoder.ended:
                    end_seen_at = end_seen_at or time.monotonic()
                    if self.decoder.summary_done:
                        break
            if not self.decoder.ended and (pending or self.rx_buffer):
                raise ValueError('Incomplete final serial line')
        except Exception as exc:
            self.error = str(exc)
            self.first.set()
            self.armed.set()

    def check(self):
        if self.error:
            raise ValueError('Power acquisition failed: ' + self.error)
        if self.decoder and self.decoder.ended and not self.closed:
            raise ValueError('Power acquisition ended before the TLS attempt finished')

    def stop(self):
        if self.closed:
            return self.info
        self.closed = True
        try:
            if self.serial and self.start_requested:
                self.info['stop_command_monotonic_ns'] = time.monotonic_ns()
                self._send('stop')
                if self.worker:
                    self.worker.join(timeout=5)
                    if self.worker.is_alive():
                        self.error = self.error or 'No end marker after stop'
                        self.halt.set()
                        self.worker.join(timeout=1)
        except Exception as exc:
            self.error = self.error or str(exc)
        finally:
            self.halt.set()
            if self.serial:
                self.serial.close()
            if self.worker and self.worker.is_alive():
                self.worker.join(timeout=1)
            for handle in (self.raw, self.commands, self.csv_file):
                if handle:
                    handle.close()
            decoder = self.decoder
            self.info.update(error=self.error, samples=decoder.count if decoder else 0,
                             next_record_id=decoder.next_id if decoder else None,
                             missing_samples=decoder.missing if decoder else None,
                             end_received=bool(decoder and decoder.ended),
                             summary_received=bool(decoder and decoder.summary_done),
                             complete=bool(decoder and decoder.ended and decoder.count and
                                           not decoder.missing and not self.error))
            self.info['files'] = {
                p.name: dict(bytes=p.stat().st_size, sha256=hashlib.sha256(p.read_bytes()).hexdigest())
                for p in self.directory.iterdir() if p.is_file() and p.name != 'capture.json'}
            (self.directory / 'capture.json').write_text(json.dumps(self.info, indent=2) + '\n')
        return self.info
