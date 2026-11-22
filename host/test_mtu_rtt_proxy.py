"""Offline checks for proxy TCP readiness and byte-transparent relay setup."""
import socket
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import mtu_rtt_proxy as proxy


class ProxySocketTests(unittest.TestCase):
    def test_ready_follows_upstream_connect_and_precedes_client_accept(self):
        events = []
        control = MagicMock()
        upstream = MagicMock()
        listener = MagicMock()
        client = MagicMock()
        control.__enter__.return_value = control
        upstream.__enter__.return_value = upstream
        listener.__enter__.return_value = listener
        client.__enter__.return_value = client
        control.recv.return_value = b'ARM\n'
        control.sendall.side_effect = lambda data: events.append(('response', data))
        listener.listen.side_effect = lambda _: events.append(('listen', None))
        listener.accept.side_effect = lambda: (events.append(('accept', None)) or
                                               (client, ('127.0.0.1', 50000)))

        def connect(*_args, **_kwargs):
            events.append(('upstream_connected', None))
            return upstream

        with patch.object(proxy.socket, 'socket', return_value=listener), \
                patch.object(proxy.socket, 'create_connection', side_effect=connect), \
                patch.object(proxy, 'relay') as relay_mock:
            proxy.arm(control, ('127.0.0.1', 4443), ('0.0.0.0', 4443))

        self.assertEqual([name for name, _ in events],
                         ['upstream_connected', 'listen', 'response', 'accept'])
        self.assertEqual(events[2], ('response', b'READY\n'))
        for sock in (listener, client, upstream):
            sock.setsockopt.assert_any_call(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        relay_mock.assert_called_once_with(client, upstream, None, None)

    def test_paced_relay_preserves_bytes_and_spaces_writes(self):
        bridge, client = socket.socketpair()
        upstream, server = socket.socketpair()
        bridge.settimeout(3)
        server.settimeout(3)
        worker = threading.Thread(target=proxy.relay,
                                  args=(client, upstream, 26, 62), daemon=True)
        try:
            worker.start()
            server.sendall(b'x' * 2400)
            server.shutdown(socket.SHUT_WR)
            first = bridge.recv(1200)
            first_time = time.monotonic()
            second = bridge.recv(1200)
            second_time = time.monotonic()
            self.assertEqual(first + second, b'x' * 2400)
            self.assertGreater(second_time - first_time, 0.25)
            bridge.shutdown(socket.SHUT_WR)
            worker.join(3)
            self.assertFalse(worker.is_alive())
        finally:
            for sock in (bridge, client, upstream, server):
                sock.close()

    def test_upstream_failure_never_admits_client(self):
        control = MagicMock()
        control.__enter__.return_value = control
        control.recv.return_value = b'ARM\n'
        with patch.object(proxy.socket, 'create_connection', side_effect=OSError('refused')), \
                patch.object(proxy.socket, 'socket') as listener:
            proxy.arm(control, ('127.0.0.1', 4443), ('0.0.0.0', 4443))
        listener.assert_not_called()
        self.assertIn(b'ERROR upstream connect:', control.sendall.call_args.args[0])


if __name__ == '__main__':
    unittest.main()
