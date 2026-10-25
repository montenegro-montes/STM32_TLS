"""Identify V3PWR roles using USB topology or a bounded whoami-only query."""
import plistlib
import re
import subprocess
import sys
import time


def v3pwr_candidates(ports):
    return [p for p in ports if getattr(p, 'vid', None) == 0x0483 and
            getattr(p, 'pid', None) == 0x3757]


def board_uart_candidates(ports, metadata):
    legacy = [p for p in ports if getattr(p, 'vid', None) == 0x0483 and
              getattr(p, 'pid', None) != 0x3757 and
              'V3PWR' not in ((p.description or '') + (p.product or '')).upper() and
              (getattr(p, 'pid', None) in (0x3748, 0x374A, 0x374B, 0x374E, 0x374F, 0x3752) or
               'STLINK' in ((p.description or '') + (p.product or '')).upper().replace('-', ''))]
    v3_uart = [p for p in ports if getattr(p, 'vid', None) == 0x0483 and
               getattr(p, 'pid', None) == 0x3757 and
               metadata.get(p.device, {}).get('interface') == 1]
    return legacy + v3_uart


def query_power_identity(port):
    """Send only the documented identity query, with no control/power commands."""
    import serial
    connection = serial.Serial(port=None, baudrate=115200, timeout=0.1,
                               write_timeout=1, exclusive=True)
    try:
        # Configure modem lines before opening; do not deliberately pulse reset.
        connection.dtr = False
        connection.rts = False
        connection.port = port.device
        connection.open()
        connection.write(b'whoami\r\n')
        connection.flush()
        deadline = time.monotonic() + 2
        pending = b''
        while time.monotonic() < deadline:
            pending += connection.read(min(4096, max(1, connection.in_waiting)))
            if len(pending) > 8192:
                raise ValueError('Identity response exceeds limit')
            while b'\n' in pending:
                line, pending = pending.split(b'\n', 1)
                text = line.decode('ascii', errors='replace').strip()
                if text.startswith('stlp >'):
                    text = text[6:].strip()
                match = re.fullmatch(r'ack STLINK-V3PWR ([0-9a-fA-F]{24})', text)
                if match:
                    identity = match[1].upper()
                    expected = getattr(port, 'serial_number', None)
                    if expected and identity != expected.upper():
                        raise ValueError('PWR identity differs from the USB serial number')
                    return identity
        return None
    finally:
        connection.close()


def discover_power_roles(ports, metadata, board=None):
    """Fallback for missing USB metadata; never query unrelated serial devices."""
    metadata = dict(metadata)
    diagnostics = {}
    candidates = v3pwr_candidates(ports)
    for port in candidates:
        if port.device == board or port.device in metadata:
            continue
        try:
            identity = query_power_identity(port)
            if identity is None:
                diagnostics[port.device] = 'No PWR identity response'
                continue
            metadata[port.device] = dict(interface=4, serial=identity,
                                         location=getattr(port, 'location', None),
                                         method='whoami')
            diagnostics[port.device] = 'Verified PWR identity'
            # UM3291 specifies two VCPs per V3PWR. Pair only an exact USB device.
            serial = getattr(port, 'serial_number', None)
            siblings = [p for p in candidates if serial and
                        getattr(p, 'serial_number', None) == serial and
                        getattr(p, 'location', None) == getattr(port, 'location', None)]
            if len(siblings) == 2:
                for sibling in siblings:
                    if sibling.device != port.device and sibling.device not in metadata:
                        metadata[sibling.device] = dict(interface=1, serial=identity,
                            location=getattr(port, 'location', None), method='paired_with_verified_PWR')
        except (OSError, ValueError) as exc:
            diagnostics[port.device] = str(exc)
    return metadata, diagnostics


def registry_ports(tree):
    """Associate each callout node with its enclosing USB device/interface."""
    found = {}

    def walk(node, identity=None, interface=None):
        if not isinstance(node, dict):
            return
        if 'idVendor' in node and 'idProduct' in node:
            identity = (node['idVendor'], node['idProduct'],
                        node.get('USB Serial Number'), node.get('locationID'))
            interface = None
        if 'bInterfaceNumber' in node:
            interface = node['bInterfaceNumber']
        device = node.get('IOCalloutDevice')
        if (identity and identity[:2] == (0x0483, 0x3757) and
                isinstance(device, str) and device.startswith('/dev/cu.') and
                type(interface) is int and interface in (1, 4)):
            item = dict(interface=interface, serial=identity[2], location=identity[3])
            if device in found and found[device] != item:
                raise ValueError('Conflicting USB interfaces for ' + device)
            found[device] = item
        for child in node.get('IORegistryEntryChildren', []):
            walk(child, identity, interface)

    for node in tree:
        walk(node)
    return found


def macos_stlink_ports():
    if sys.platform != 'darwin':
        return {}, 'USB interface discovery is currently available on macOS only'
    for device_class in ('IOUSBHostDevice', 'IOUSBDevice'):
        try:
            result = subprocess.run(
                ['/usr/sbin/ioreg', '-a', '-r', '-c', device_class, '-l', '-w', '0'],
                capture_output=True, timeout=5, check=True)
            found = registry_ports(plistlib.loads(result.stdout))
            if found:
                return found, None
        except (OSError, ValueError, plistlib.InvalidFileException,
                subprocess.SubprocessError) as exc:
            return {}, 'USB interface discovery unavailable: ' + str(exc)
    return {}, 'STLINK-V3PWR interface numbers are not exposed by the USB registry'


def identify_ports(ports, metadata, board=None, meter=None):
    """Select unambiguous roles; preserve explicit choices and reject swapped roles."""
    available = {p.device for p in ports}
    metadata = {device: item for device, item in metadata.items() if device in available}
    if board in metadata and metadata[board]['interface'] != 1:
        raise ValueError('Selected board UART is the meter PWR interface: ' + board)
    if meter in metadata and metadata[meter]['interface'] != 4:
        raise ValueError('Selected meter PWR port is the board UART interface: ' + meter)
    if not board:
        uart = [device for device, item in metadata.items() if item['interface'] == 1]
        legacy = [p.device for p in board_uart_candidates(ports, metadata)
                  if p.device not in metadata]
        if meter in metadata:
            uart = [device for device in uart if
                    (metadata[device]['serial'], metadata[device]['location']) ==
                    (metadata[meter]['serial'], metadata[meter]['location'])]
        if len(legacy) == 1:
            board = legacy[0]
        elif len(uart) == 1 and not legacy:
            board = uart[0]
    if not meter:
        power = [device for device, item in metadata.items() if item['interface'] == 4]
        if board in metadata:
            power = [device for device in power if
                     (metadata[device]['serial'], metadata[device]['location']) ==
                     (metadata[board]['serial'], metadata[board]['location'])]
        if len(power) == 1:
            meter = power[0]
    return board, meter
