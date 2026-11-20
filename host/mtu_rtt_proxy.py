"""Byte-transparent one-connection-at-a-time TCP relay for the network lab."""
import argparse
import select
import socket

CONTROL = ('127.0.0.1', 4444)


def address(value):
    host, port = value.rsplit(':', 1)
    return host, int(port)


def configure_tcp_socket(sock):
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def relay(client, upstream):
    sockets = (client, upstream)
    for sock in sockets:
        sock.setblocking(False)
    pending = {client: bytearray(), upstream: bytearray()}
    reading = set(sockets)
    while reading or any(pending.values()):
        readable, writable, _ = select.select(list(reading),
            [sock for sock in sockets if pending[sock]], [], 1)
        for sock in readable:
            data = sock.recv(65536)
            other = upstream if sock is client else client
            if data:
                pending[other].extend(data)
            else:
                reading.remove(sock)
                if not pending[other]:
                    other.shutdown(socket.SHUT_WR)
        for sock in writable:
            sent = sock.send(pending[sock])
            del pending[sock][:sent]
            other = upstream if sock is client else client
            if other not in reading and not pending[sock]:
                sock.shutdown(socket.SHUT_WR)


def arm(control, upstream_address, listen_address):
    """Open the shaped upstream leg before admitting a TLS client."""
    with control:
        if control.recv(4) != b'ARM\n':
            control.sendall(b'ERROR invalid arm request\n')
            return
        try:
            upstream = socket.create_connection(upstream_address, timeout=10)
        except OSError as exc:
            control.sendall(f'ERROR upstream connect: {exc}\n'.encode())
            return
        with upstream:
            configure_tcp_socket(upstream)
            with socket.socket() as listener:
                configure_tcp_socket(listener)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(listen_address)
                listener.listen(1)
                control.sendall(b'READY\n')
                client, _ = listener.accept()
                with client:
                    configure_tcp_socket(client)
                    relay(client, upstream)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--listen')
    parser.add_argument('--upstream')
    parser.add_argument('--arm', action='store_true')
    args = parser.parse_args()
    if args.arm:
        with socket.create_connection(CONTROL, timeout=15) as control:
            control.settimeout(15)
            control.sendall(b'ARM\n')
            response = control.recv(256).decode().strip()
            if response != 'READY':
                raise RuntimeError(response)
            print(response, flush=True)
        return
    if not args.listen or not args.upstream:
        parser.error('--listen and --upstream are required in proxy mode')
    with socket.socket() as control_listener:
        control_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        control_listener.bind(CONTROL)
        control_listener.listen(1)
        while True:
            control, _ = control_listener.accept()
            arm(control, address(args.upstream), address(args.listen))


if __name__ == '__main__':
    main()
