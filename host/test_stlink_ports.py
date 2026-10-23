"""Synthetic USB-topology checks; no ioreg or serial calls are executed."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from stlink_ports import (identify_ports, registry_ports, v3pwr_candidates,
                          discover_power_roles)


def usb(serial, location, uart, power):
    return dict(idVendor=0x0483, idProduct=0x3757,
                **{'USB Serial Number': serial, 'locationID': location,
                   'IORegistryEntryChildren': [
                       dict(bInterfaceNumber=number, IORegistryEntryChildren=[
                           dict(IORegistryEntryChildren=[dict(IOCalloutDevice=device)])])
                       for number, device in ((1, uart), (4, power))]})


def ports(*devices):
    return [SimpleNamespace(device=device, vid=0x0483,
                            description='STLINK-V3PWR', product='STLINK-V3PWR')
            for device in devices]


class PortRolesTests(unittest.TestCase):
    def test_identity_fallback_filters_meter_ports_and_keeps_nucleo_uart_separate(self):
        serial = '003F00393333511134333831'
        power, uart, nucleo = '/dev/cu.usbmodem105', '/dev/cu.usbmodem102', '/dev/cu.usbmodem1103'
        available = [SimpleNamespace(device=device, vid=0x0483, pid=pid,
                    description=label, product=label, serial_number=identity, location=location)
                    for device, pid, label, identity, location in (
                        (power, 0x3757, 'STLINK-V3PWR', serial, '0-1'),
                        (uart, 0x3757, 'STLINK-V3PWR', serial, '0-1'),
                        (nucleo, 0x374e, 'STM32 STLink', 'other', '0-2'))]
        available.append(SimpleNamespace(device='/dev/cu.Bluetooth', vid=None, pid=None))
        self.assertEqual([p.device for p in v3pwr_candidates(available)], [power, uart])
        with patch('stlink_ports.query_power_identity', return_value=serial) as query:
            metadata, diagnostics = discover_power_roles(available, {})
        query.assert_called_once_with(available[0])
        self.assertEqual(metadata[power]['interface'], 4)
        self.assertEqual(metadata[uart]['interface'], 1)
        self.assertEqual(identify_ports(available, metadata), (nucleo, power))
        self.assertEqual(diagnostics[power], 'Verified PWR identity')

    def test_no_response_does_not_establish_a_power_role(self):
        candidates = [SimpleNamespace(device='/dev/cu.unknown', vid=0x0483, pid=0x3757)]
        with patch('stlink_ports.query_power_identity', return_value=None):
            metadata, _ = discover_power_roles(candidates, {})
        self.assertEqual(metadata, {})

    def test_interface_numbers_override_device_suffix_order(self):
        uart, power = '/dev/cu.usbmodem105', '/dev/cu.usbmodem102'
        metadata = registry_ports([usb('serial-a', 1, uart, power)])
        self.assertEqual(identify_ports(ports(power, uart), metadata), (uart, power))
        with self.assertRaises(ValueError):
            identify_ports(ports(power, uart), metadata, board=power)
        with self.assertRaises(ValueError):
            identify_ports(ports(power, uart), metadata, meter=uart)

    def test_multiple_devices_require_selection_then_pair_by_identity(self):
        a, b = ('/dev/cu.a1', '/dev/cu.a4'), ('/dev/cu.b1', '/dev/cu.b4')
        metadata = registry_ports([usb('a', 1, *a), usb('b', 2, *b)])
        available = ports(*a, *b)
        self.assertEqual(identify_ports(available, metadata), (None, None))
        self.assertEqual(identify_ports(available, metadata, board=b[0]), b)
        self.assertEqual(identify_ports(available, metadata, meter=a[1]), a)

    def test_unknown_or_disconnected_interfaces_are_not_guessed(self):
        node = usb('a', 1, '/dev/cu.a1', '/dev/cu.a4')
        del node['IORegistryEntryChildren'][0]['bInterfaceNumber']
        self.assertNotIn('/dev/cu.a1', registry_ports([node]))
        self.assertEqual(identify_ports(ports('/dev/cu.a1'), {}), (None, None))
        self.assertEqual(identify_ports([], registry_ports([node])), (None, None))


if __name__ == '__main__':
    unittest.main()
